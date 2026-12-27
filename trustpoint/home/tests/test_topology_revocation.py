# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Scope-based bulk revocation shortcuts in device, domain, and CA views."""

from http import HTTPStatus
from typing import Any

import pytest
from bs4 import BeautifulSoup
from django.contrib.auth.models import Permission
from django.test import Client
from django.urls import reverse

from devices.models import DeviceModel
from home.tests.test_topology import sign_in
from management.models import AuditLog
from pki.models import DomainModel, RevokedCertificateModel
from pki.tests.credential_helpers import issue_test_credential

pytestmark = pytest.mark.django_db


def _revoke_url(scope: str, pk: int) -> str:
    return f'{reverse("home:revoke_scope")}?scope={scope}&pk={pk}'


def test_revoke_all_shortcuts_require_permission(
    admin_client: Client,
    client: Client,
    django_user_model: Any,
    tls_client_credential_instance: dict[str, Any],
) -> None:
    """Device, domain, and CA detail views expose the shortcut only with revoke permission."""
    data = tls_client_credential_instance
    device, domain, ca = data['device'], data['domain'], data['issuing_ca']
    for route, pk, scope in (
        ('home:device', device.pk, 'device'),
        ('home:domain', domain.pk, 'domain'),
        ('home:authority', ca.pk, 'ca'),
    ):
        page = BeautifulSoup(admin_client.get(reverse(route, args=[pk])).content, 'html.parser')
        assert page.select_one(f'main a[href="{_revoke_url(scope, pk)}"]')

    sign_in(client, django_user_model, 'manage_devices', 'manage_domains', 'manage_cas')
    page = BeautifulSoup(client.get(reverse('home:device', args=[device.pk])).content, 'html.parser')
    assert not page.select_one(f'main a[href="{_revoke_url("device", device.pk)}"]')
    response = client.post(_revoke_url('device', device.pk), {'revocation_reason': 'keyCompromise'})
    assert response.status_code == HTTPStatus.FORBIDDEN


def test_revoke_all_device_scope(admin_client: Client, tls_client_credential_instance: dict[str, Any]) -> None:
    """The device shortcut revokes all active local credentials for that device only."""
    data = tls_client_credential_instance
    device, issued = data['device'], data['issued_credential']
    second = issue_test_credential(device, 'tls_client', common_name='Second client')
    other_domain = DomainModel.objects.create(unique_name='other-revoke-domain', issuing_ca=data['issuing_ca'])
    other_device = DeviceModel.objects.create(common_name='other-revoke-device', domain=other_domain)
    other = issue_test_credential(other_device, 'tls_client', common_name='Other client')
    url = _revoke_url('device', device.pk)

    confirm = admin_client.get(url)
    assert confirm.status_code == HTTPStatus.OK
    assert confirm.context['count'] == 2
    assert not RevokedCertificateModel.objects.filter(certificate=issued.credential.certificate).exists()

    response = admin_client.post(
        url,
        {'scope': 'device', 'pk': str(device.pk), 'revocation_reason': 'keyCompromise'},
    )
    assert response.status_code == HTTPStatus.FOUND
    assert response.url == reverse('home:device', args=[device.pk])
    for credential in (issued, second):
        revocation = RevokedCertificateModel.objects.get(certificate=credential.credential.certificate)
        assert revocation.revocation_reason == 'keyCompromise'
    assert not RevokedCertificateModel.objects.filter(certificate=other.credential.certificate).exists()
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.CREDENTIAL_REVOKED).count() == 2


def test_revoke_all_domain_scope(admin_client: Client, tls_client_credential_instance: dict[str, Any]) -> None:
    """The domain shortcut revokes credentials of devices in that domain."""
    data = tls_client_credential_instance
    domain, issued = data['domain'], data['issued_credential']
    other_domain = DomainModel.objects.create(unique_name='other-domain-scope', issuing_ca=data['issuing_ca'])
    other_device = DeviceModel.objects.create(common_name='other-domain-device', domain=other_domain)
    other = issue_test_credential(other_device, 'tls_client', common_name='Other domain client')

    response = admin_client.post(
        _revoke_url('domain', domain.pk),
        {'scope': 'domain', 'pk': str(domain.pk), 'revocation_reason': 'superseded'},
    )
    assert response.status_code == HTTPStatus.FOUND
    assert response.url == reverse('home:domain', args=[domain.pk])
    assert RevokedCertificateModel.objects.filter(
        certificate=issued.credential.certificate,
        revocation_reason='superseded',
    ).exists()
    assert not RevokedCertificateModel.objects.filter(certificate=other.credential.certificate).exists()


@pytest.mark.parametrize('scope', ['domain', 'device'])
def test_revoke_earlier_member(
    admin_client: Client, tls_client_credential_instance: dict[str, Any], scope: str
) -> None:
    """A revoked replacement must not hide an older active certificate."""
    issued = tls_client_credential_instance['issued_credential']
    earlier = issued.credential.certificate
    replacement = issue_test_credential(issued.device, 'tls_client', common_name='replacement')
    issued.credential.update_keyless_credential(replacement.credential.get_certificate(), [])
    RevokedCertificateModel.objects.create(certificate=replacement.credential.certificate)
    url = _revoke_url(scope, tls_client_credential_instance[scope].pk)
    assert admin_client.get(url).context['count'] == 1
    assert admin_client.post(url, {'revocation_reason': 'superseded'}).status_code == HTTPStatus.FOUND
    assert RevokedCertificateModel.objects.filter(certificate=earlier).exists()


def test_revoke_all_ca_scope(admin_client: Client, tls_client_credential_instance: dict[str, Any]) -> None:
    """The CA shortcut revokes certificates issued by that CA."""
    data = tls_client_credential_instance
    ca, issued = data['issuing_ca'], data['issued_credential']
    url = _revoke_url('ca', ca.pk)
    confirm = admin_client.get(url)
    assert confirm.status_code == HTTPStatus.OK
    assert confirm.context['count'] >= 1

    response = admin_client.post(
        url,
        {'scope': 'ca', 'pk': str(ca.pk), 'revocation_reason': 'cessationOfOperation'},
    )
    assert response.status_code == HTTPStatus.FOUND
    assert response.url == reverse('home:authority', args=[ca.pk])
    assert RevokedCertificateModel.objects.filter(
        certificate=issued.credential.certificate,
        ca=ca,
        revocation_reason='cessationOfOperation',
    ).exists()
    audit = AuditLog.objects.get(operation_type=AuditLog.OperationType.CREDENTIAL_REVOKED)
    assert audit.details['scope'] == 'ca'
