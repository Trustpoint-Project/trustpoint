# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Regression coverage for child imports and device-bound issuance."""

from http import HTTPStatus
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.hazmat.primitives.serialization import NoEncryption, pkcs12
from django.contrib.auth.models import Permission
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse

from devices.models import DeviceModel, NoOnboardingPkiProtocol
from home.tests.test_topology import sign_in
from home.tests.test_topology_creation import PANEL
from management.models import SecurityConfig
from onboarding.models import (
    NoOnboardingConfigModel,
    OnboardingConfigModel,
    OnboardingPkiProtocol,
    OnboardingProtocol,
    OnboardingStatus,
)
from pki.models import CaModel, IssuedCredentialModel
from pki.models.cert_profile import CertificateProfileModel
from pki.models.domain import DomainAllowedCertificateProfileModel
from pki.util.x509 import CertificateGenerator

pytestmark = pytest.mark.django_db


def test_import_child(admin_client: Client, issuing_ca_instance: dict[str, Any]) -> None:
    """A verified direct child reuses the recorded parent and ignores posted role and parent IDs."""
    parent = issuing_ca_instance['issuing_ca']
    policy = SecurityConfig.objects.create(permitted_no_onboarding_pki_protocols=[NoOnboardingPkiProtocol.MANUAL.value])
    url = reverse('home:import_child', args=[parent.pk])
    assert admin_client.get(url).status_code == HTTPStatus.NOT_FOUND
    policy.allow_imported_private_keys = True
    policy.save()
    assert b'multipart/form-data' in admin_client.get(url, headers=PANEL).content
    cert, key = CertificateGenerator.create_issuing_ca(issuing_ca_instance['priv_key'], 'Root CA', 'Child')
    bundle = pkcs12.serialize_key_and_certificates(b'Child', key, cert, [issuing_ca_instance['cert']], NoEncryption())
    result = admin_client.post(
        url,
        {
            'pkcs12_file': SimpleUploadedFile('child.p12', bundle),
            'unique_name': 'Child',
            'parent_ca': '99999',
            'ca_role': CaModel.CaRole.MANAGEMENT,
        },
        headers=PANEL,
    )
    assert result.status_code == HTTPStatus.CREATED, result.content[:400]
    child = CaModel.objects.get(pk=result.json()['created'])
    assert child.parent_ca == parent
    assert not child.is_management_ca
    detail = admin_client.get(reverse('home:authority', args=[parent.pk]), {'child': child.pk})
    assert b'data-revealed' in detail.content


def test_wrong_parent(admin_client: Client, issuing_ca_instance: dict[str, Any]) -> None:
    """Even a valid chain with the same issuer name cannot bind to a different parent key."""
    SecurityConfig.objects.create(
        allow_imported_private_keys=True, permitted_no_onboarding_pki_protocols=[NoOnboardingPkiProtocol.MANUAL.value]
    )
    parent = issuing_ca_instance['issuing_ca']
    root, root_key = CertificateGenerator.create_root_ca(cn='Root CA')
    cert, key = CertificateGenerator.create_issuing_ca(root_key, 'Root CA', 'Child')
    bundle = pkcs12.serialize_key_and_certificates(b'Child', key, cert, [root], NoEncryption())
    url = reverse('home:import_child', args=[parent.pk])
    result = admin_client.post(url, {'pkcs12_file': SimpleUploadedFile('child.p12', bundle)}, headers=PANEL)
    assert result.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert b'selected parent' in result.content
    assert not parent.child_cas.exists()


def test_same_name_parent_signature_is_rejected(admin_client: Client, issuing_ca_instance: dict[str, Any]) -> None:
    """A chain starting with the parent name fails validation instead of raising InvalidSignature."""
    SecurityConfig.objects.create(
        allow_imported_private_keys=True, permitted_no_onboarding_pki_protocols=[NoOnboardingPkiProtocol.MANUAL.value]
    )
    parent = issuing_ca_instance['issuing_ca']
    parent_cert = parent.get_certificate()
    assert parent_cert is not None
    parent_cn = parent_cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    root, root_key = CertificateGenerator.create_root_ca(cn=parent_cn)
    cert, key = CertificateGenerator.create_issuing_ca(root_key, parent_cn, 'Same Name Child')
    bundle = pkcs12.serialize_key_and_certificates(b'Child', key, cert, [parent_cert, root], NoEncryption())
    url = reverse('home:import_child', args=[parent.pk])
    result = admin_client.post(url, {'pkcs12_file': SimpleUploadedFile('child.p12', bundle)}, headers=PANEL)
    assert result.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert b'selected parent did not directly issue' in result.content
    assert not parent.child_cas.exists()


def test_manual_credential(
    admin_client: Client, client: Client, django_user_model: Any, domain_instance: dict[str, Any]
) -> None:
    """Device access alone never exposes an issuance action."""
    config = NoOnboardingConfigModel.objects.create(pki_protocols=NoOnboardingPkiProtocol.MANUAL)
    device = DeviceModel.objects.create(
        common_name='Pump', domain=domain_instance['domain'], no_onboarding_config=config
    )
    url = reverse('home:device', args=[device.pk])
    sign_in(client, django_user_model, 'manage_devices')
    assert not client.get(url).context['issue_application']
    target = admin_client.get(url).context['issue_application']
    assert target == reverse('devices:devices_no_onboarding_clm_issue_application_credential', args=[device.pk])
    chooser = admin_client.get(target)
    assert chooser.context['device'] == device
    assert f'<strong>Pump</strong> #{device.pk}'.encode() in chooser.content
    assert b'Choose an application certificate profile' in chooser.content
    assert b'issue a new domain credential' not in chooser.content
    config.pki_protocols = 0
    config.save()
    assert not admin_client.get(url).context['issue_application']


def test_pending_onboarding(admin_client: Client, domain_instance: dict[str, Any]) -> None:
    """Onboarding must finish before the application credential chooser is usable."""
    config = OnboardingConfigModel.objects.create(
        onboarding_protocol=OnboardingProtocol.MANUAL, pki_protocols=OnboardingPkiProtocol.EST
    )
    device = DeviceModel.objects.create(common_name='Mill', domain=domain_instance['domain'], onboarding_config=config)
    url = reverse('home:device', args=[device.pk])
    assert not admin_client.get(url).context['issue_application']
    config.onboarding_status = OnboardingStatus.ONBOARDED
    config.save()
    target = admin_client.get(url).context['issue_application']
    assert target
    assert admin_client.get(target).context['device'] == device


def test_expanded_device_poll(admin_client: Client, domain_instance: dict[str, Any]) -> None:
    """Compare visible values even outside the preview, keeping the expanded payload small."""
    domain = domain_instance['domain']
    DeviceModel.objects.bulk_create([DeviceModel(common_name=f'pump-{i:03d}', domain=domain) for i in range(50)])
    url = reverse('home:domain', args=[domain.pk], query={'show': 'all'})
    full = admin_client.get(url)
    headers = {'X-Topology-Read': '1', 'X-Topology-Check': '1'}
    check = admin_client.get(url, headers=headers)
    assert b'pump-049' in full.content
    assert b'pump-049' not in check.content
    assert check.context['device_revision'] == full.context['device_revision']
    assert 'X-Topology-Check' in check['Vary']
    DeviceModel.objects.filter(common_name='pump-049').update(common_name='pump-050')
    assert admin_client.get(url, headers=headers).context['device_revision'] != full.context['device_revision']


def test_child_access(
    client: Client, admin_client: Client, django_user_model: Any, issuing_ca_instance: dict[str, Any]
) -> None:
    """Check parent eligibility and access on submission, even after an allowed GET."""
    parent = issuing_ca_instance['issuing_ca']
    policy = SecurityConfig.objects.create(allow_imported_private_keys=True)
    url = reverse('home:import_child', args=[parent.pk])
    sign_in(client, django_user_model, 'manage_domains')
    assert client.post(url, {}).status_code == HTTPStatus.FORBIDDEN
    assert admin_client.get(url).status_code == HTTPStatus.NOT_FOUND
    policy.permitted_no_onboarding_pki_protocols = [NoOnboardingPkiProtocol.MANUAL.value]
    policy.save()
    assert admin_client.get(url).status_code == HTTPStatus.OK
    CaModel.objects.filter(pk=parent.pk).update(is_active=False)
    assert admin_client.post(url, {}).status_code == HTTPStatus.NOT_FOUND


@pytest.mark.parametrize('gds', [False, True])
def test_direct_help_access(
    client: Client, admin_client: Client, django_user_model: Any, domain_instance: dict[str, Any], gds: bool
) -> None:
    """REST and GDS link directly to the permitted device-specific instructions."""
    config = OnboardingConfigModel.objects.create(
        onboarding_protocol=OnboardingProtocol.OPC_GDS_PUSH if gds else OnboardingProtocol.MANUAL,
        onboarding_status=OnboardingStatus.ONBOARDED,
        pki_protocols=OnboardingPkiProtocol.OPC_GDS_PUSH if gds else OnboardingPkiProtocol.REST,
    )
    device = DeviceModel.objects.create(
        common_name='Controller',
        domain=domain_instance['domain'],
        onboarding_config=config,
        device_type=DeviceModel.DeviceType.OPC_UA_GDS_PUSH if gds else DeviceModel.DeviceType.GENERIC_DEVICE,
        ip_address='192.0.2.1',
    )
    sign_in(client, django_user_model, 'manage_devices', 'issue_certificates')
    url = reverse('home:device', args=[device.pk])
    assert not client.get(url).context['issue_application']
    method = 'opc_ua_gds_push' if gds else 'rest'
    assert admin_client.get(url).context['issue_application'] == reverse(
        f'devices:devices_onboarding_clm_issue_application_credential_{method}_domain_credential', args=[device.pk]
    )


@pytest.mark.parametrize('protocol', [OnboardingPkiProtocol.CMP, OnboardingPkiProtocol.EST])
def test_onboarded_protocol_access(
    client: Client, django_user_model: Any, domain_instance: dict[str, Any], protocol: OnboardingPkiProtocol
) -> None:
    """Every onboarded method leads to a help page, even when a chooser comes first."""
    config = OnboardingConfigModel.objects.create(
        onboarding_protocol=OnboardingProtocol.MANUAL,
        onboarding_status=OnboardingStatus.ONBOARDED,
        pki_protocols=protocol,
    )
    device = DeviceModel.objects.create(common_name='Motor', domain=domain_instance['domain'], onboarding_config=config)
    sign_in(client, django_user_model, 'manage_devices', 'issue_certificates')
    url = reverse('home:device', args=[device.pk])
    assert not client.get(url).context['issue_application']
    user = django_user_model.objects.get(username='topology')
    user.user_permissions.add(Permission.objects.get(codename='view_help_pages'))
    target = client.get(url).context['issue_application']
    assert target
    assert 'opc-ua-gds-push' not in target
    methods = client.get(target).context['sections']
    assert [item['protocol'] for item in methods if item['enabled']] == [protocol.name.lower()]


def test_secret_help_access(client: Client, django_user_model: Any, domain_instance: dict[str, Any]) -> None:
    """An issuer without secret access can still choose manual issuance on a mixed device."""
    config = NoOnboardingConfigModel.objects.create(
        pki_protocols=NoOnboardingPkiProtocol.CMP_SHARED_SECRET, cmp_shared_secret='test-secret'
    )
    device = DeviceModel.objects.create(
        common_name='Relay', domain=domain_instance['domain'], no_onboarding_config=config
    )
    sign_in(client, django_user_model, 'manage_devices', 'issue_certificates', 'view_help_pages')
    url = reverse('home:device', args=[device.pk])
    assert not client.get(url).context['issue_application']
    config.set_pki_protocols([NoOnboardingPkiProtocol.MANUAL, NoOnboardingPkiProtocol.CMP_SHARED_SECRET])
    config.save()
    target = client.get(url).context['issue_application']
    assert [item['protocol'] for item in client.get(target).context['sections']] == ['manual']
    user = django_user_model.objects.get(username='topology')
    user.user_permissions.add(Permission.objects.get(codename='download_credentials'))
    assert any(
        item['protocol'] == 'cmp-shared-secret' and item['enabled'] for item in client.get(target).context['sections']
    )


@pytest.mark.usefixtures('cert_profile_instance')
def test_domain_credential_action(
    admin_client: Client, client: Client, django_user_model: Any, domain_instance: dict[str, Any]
) -> None:
    """Pending onboarding offers its domain credential without exposing the application flow."""
    config = OnboardingConfigModel.objects.create(
        onboarding_protocol=OnboardingProtocol.MANUAL, pki_protocols=OnboardingPkiProtocol.EST
    )
    device = DeviceModel.objects.create(common_name='Press', domain=domain_instance['domain'], onboarding_config=config)
    url = reverse('home:device', args=[device.pk])
    target = reverse(
        'devices:devices_certificate_lifecycle_management_choose_domain_credential_issuance_method',
        kwargs={'pk': device.pk, 'profile_id': device.domain.get_domain_credential_profile().pk},
    )
    response = admin_client.get(url)
    assert response.context['issue_domain'] == target
    assert not response.context['issue_application']
    assert b'+ Domain credential' in response.content
    sign_in(client, django_user_model, 'manage_devices')
    assert not client.get(url).context['issue_domain']
    config.onboarding_status = OnboardingStatus.ONBOARDED
    config.save()
    response = admin_client.get(url)
    assert response.context['issue_domain']
    assert response.context['issue_application']
    assert b'+ Credential' in response.content
    type(device.domain).objects.filter(pk=device.domain_id).update(is_active=False)
    detail = admin_client.get(url)
    assert not detail.context['issue_domain']
    assert not detail.context['issue_application']


def test_device_inline_clm_settings_and_actions(
    admin_client: Client, tls_client_credential_instance: dict[str, Any]
) -> None:
    """The device topology includes CLM settings and credential actions in place."""
    data = tls_client_credential_instance
    device, issued = data['device'], data['issued_credential']
    url = reverse('home:device', args=[device.pk])
    page = BeautifulSoup(admin_client.get(url, {'via': 'issuer'}).content, 'html.parser')
    assert page.select_one('.tp-device-settings form')
    assert page.select_one(
        f'.tp-device-links a[href="{reverse("home:authority", args=[device.domain.issuing_ca_id])}"]'
    )
    assert page.select_one(f'a[href^="{reverse("devices:devices_download", args=[issued.pk])}?"]')
    assert page.select_one(f'a[href^="{reverse("devices:devices_credential_revoke", args=[issued.pk])}?"]')
    SecurityConfig.objects.create(permitted_no_onboarding_pki_protocols=[NoOnboardingPkiProtocol.MANUAL.value])
    response = admin_client.post(
        url + '?via=issuer', {'common_name': 'Renamed', 'domain': device.domain_id, 'pki_protocol_manual': 'on'}
    )
    assert response.status_code == HTTPStatus.FOUND
    assert response.url == url + '?via=issuer'
    device.refresh_from_db()
    assert device.common_name == 'Renamed'
    invalid = admin_client.post(
        url + '?via=issuer', {'common_name': '', 'domain': device.domain_id, 'pki_protocol_manual': 'on'}
    )
    assert invalid.status_code == HTTPStatus.OK
    invalid_page = BeautifulSoup(invalid.content, 'html.parser')
    assert invalid_page.select_one('.tp-device-settings[open]')
    assert invalid_page.select_one('.tp-device-settings .errorlist, .tp-device-settings .invalid-feedback')


def test_credential_actions_preserve_device_context(
    admin_client: Client, tls_client_credential_instance: dict[str, Any]
) -> None:
    """Download, revoke and secret pages return to the exact device topology URL."""
    data = tls_client_credential_instance
    device, issued = data['device'], data['issued_credential']
    device_url = reverse('home:device', args=[device.pk])
    query = {'issuance': issued.pk, 'via': 'issuer'}
    page_url = f'{device_url}?issuance={issued.pk}&via=issuer'
    return_url = f'{page_url}#issuance-{issued.pk}'
    page = BeautifulSoup(admin_client.get(device_url, query).content, 'html.parser')
    card = page.select_one(f'#issuance-{issued.pk}')

    download_url = reverse('devices:devices_download', args=[issued.pk])
    download = card.select_one(f'a[href^="{download_url}"]')['href']
    downloaded = admin_client.get(download, follow=True)
    assert downloaded.status_code == HTTPStatus.OK
    assert (
        BeautifulSoup(downloaded.content, 'html.parser').select_one('.card-footer a.btn-secondary')['href']
        == return_url
    )

    revoke_url = reverse('devices:devices_credential_revoke', args=[issued.pk])
    revoke = admin_client.get(card.select_one(f'a[href^="{revoke_url}"]')['href'])
    revoke_page = BeautifulSoup(revoke.content, 'html.parser')
    assert revoke_page.select_one('input[name="next"]')['value'] == return_url
    assert revoke_page.select_one('.card-footer a.btn-secondary')['href'] == return_url
    revoked = admin_client.post(revoke_url, {'revocation_reason': 'unspecified', 'next': return_url})
    assert revoked.status_code == HTTPStatus.FOUND
    assert revoked.url == return_url


def test_change_secret_preserves_device_context(
    admin_client: Client, est_device_with_onboarding: dict[str, Any]
) -> None:
    """The secret replacement page returns to the originating device topology URL."""
    device = est_device_with_onboarding['device']
    device_url = reverse('home:device', args=[device.pk])
    page_url = f'{device_url}?via=issuer'
    page = BeautifulSoup(admin_client.get(device_url, {'via': 'issuer'}).content, 'html.parser')
    secret_url = reverse('devices:devices_change_secret', args=[device.pk])
    link = page.select_one(f'a[href^="{secret_url}?"]')
    assert link
    secret = admin_client.get(link['href'])
    assert BeautifulSoup(secret.content, 'html.parser').select_one('.card-footer a.btn-secondary')['href'] == page_url


def test_device_card_profile_actions_and_primary_details(
    admin_client: Client, tls_client_credential_instance: dict[str, Any]
) -> None:
    """A compact card names its profile, puts Details beside actions and links the primary to certificate details."""
    data = tls_client_credential_instance
    device, issued = data['device'], data['issued_credential']
    page = BeautifulSoup(admin_client.get(reverse('home:device', args=[device.pk])).content, 'html.parser')
    card = page.select_one(f'#issuance-{issued.pk}')
    assert 'TLS Client' in card.select_one('.tp-domain-link').get_text()
    actions = card.select_one('.tp-card-actions')
    assert actions.select_one('a')['href'].startswith(reverse('home:issuance', args=[device.pk, issued.pk]) + '?')
    assert actions.select_one('a').get_text(strip=True) == 'Details'
    assert any(
        link['href'].startswith(reverse('devices:devices_download', args=[issued.pk]) + '?')
        for link in actions.select('a')
    )
    assert any(
        link['href'].startswith(reverse('devices:devices_credential_revoke', args=[issued.pk]) + '?')
        for link in actions.select('a')
    )
    primary = issued.credential.certificate_id
    tile = card.select_one('details .tp-tile')
    assert tile['href'].startswith(reverse('pki:certificate-detail', args=[primary]) + '?')
    assert 'Certificate chain' in card.select_one('details').get_text()


def test_device_inline_actions_require_permission(
    client: Client, django_user_model: Any, tls_client_credential_instance: dict[str, Any]
) -> None:
    """Device management alone does not expose download or revoke actions."""
    sign_in(client, django_user_model, 'manage_devices')
    issued = tls_client_credential_instance['issued_credential']
    url = reverse('home:device', args=[tls_client_credential_instance['device'].pk])
    page = BeautifulSoup(client.get(url).content, 'html.parser')
    assert not page.select_one(f'a[href^="{reverse("devices:devices_download", args=[issued.pk])}?"]')
    assert not page.select_one(f'a[href^="{reverse("devices:devices_credential_revoke", args=[issued.pk])}?"]')
    user = django_user_model.objects.get(username='topology')
    user.user_permissions.add(Permission.objects.get(codename='download_credentials'))
    page = BeautifulSoup(client.get(url).content, 'html.parser')
    assert page.select_one(f'a[href^="{reverse("devices:devices_download", args=[issued.pk])}?"]')


def test_unconfigured_device_has_no_settings_form(admin_client: Client) -> None:
    """A device without enrollment configuration still renders without a settings form."""
    device = DeviceModel.objects.create(common_name='Unconfigured')
    response = admin_client.get(reverse('home:device', args=[device.pk]))
    assert response.status_code == HTTPStatus.OK
    assert response.context['device_form'] is None
    assert b'tp-device-settings' not in response.content


def test_manual_issuance_returns_to_topology(admin_client: Client, domain_instance: dict[str, Any]) -> None:
    """The issuance flow keeps the topology device destination and returns there after issue."""
    SecurityConfig.objects.create(permitted_no_onboarding_pki_protocols=[NoOnboardingPkiProtocol.MANUAL.value])
    config = NoOnboardingConfigModel.objects.create(pki_protocols=NoOnboardingPkiProtocol.MANUAL)
    device = DeviceModel.objects.create(
        common_name='Manual pump', domain=domain_instance['domain'], no_onboarding_config=config
    )
    profile = CertificateProfileModel.objects.create(
        unique_name='manual_return_test',
        profile_json={
            'type': 'cert_profile',
            'subj': {'common_name': {'value': 'Manual Return'}},
            'ext': {},
            'validity': {'days': 10},
        },
    )
    DomainAllowedCertificateProfileModel.objects.create(domain=domain_instance['domain'], certificate_profile=profile)
    device_url = reverse('home:device', args=[device.pk])
    return_url = device_url + '?via=issuer'
    page = BeautifulSoup(admin_client.get(device_url, {'via': 'issuer'}).content, 'html.parser')
    link = page.select_one('a[href*="issue-application-credential"]')
    assert link
    query = parse_qs(urlsplit(link['href']).query)
    assert query['next'] == [return_url]
    issue_url = reverse(
        'devices:devices_certificate_lifecycle_management_issue_profile_credential',
        kwargs={'pk': device.pk, 'profile_id': profile.pk},
    )
    response = admin_client.post(issue_url + '?' + urlencode({'next': return_url}), data={})
    assert response.status_code == HTTPStatus.FOUND
    assert response.url == return_url
    assert IssuedCredentialModel.objects.filter(device=device, common_name='Manual Return').exists()
    fallback = admin_client.post(issue_url, data={}, follow=True)
    assert fallback.status_code == HTTPStatus.OK
