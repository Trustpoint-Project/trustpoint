# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Stored path identity and certificate inspection across topology scopes."""

from datetime import timedelta
from http import HTTPStatus
from typing import Any

import pytest
from bs4 import BeautifulSoup
from cryptography import x509
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from devices.models import DeviceModel
from home.tests.test_topology import sign_in
from pki.models import CaModel, CertificateModel
from pki.models.credential import CertificateChainOrderModel
from pki.tests.credential_helpers import issue_test_credential
from pki.tests.managed_ca_helpers import create_managed_issuing_ca, create_managed_root_ca
from pki.util.x509 import CertificateGenerator
from trustpoint.settings import UIConfig

pytestmark = pytest.mark.django_db


@pytest.fixture
def paths(tls_client_credential_instance: dict[str, Any]) -> dict[str, Any]:
    """Record two primary pairs with the same member, including repeated positions."""
    data = tls_client_credential_instance
    device = data['device']
    first = data['issued_credential'].credential
    second = issue_test_credential(device, 'tls_client', common_name='Second').credential
    shared = data['issuing_ca'].credential.certificate
    CertificateChainOrderModel.objects.filter(credential__in=[first, second]).delete()
    for owner, members in [(first, [shared, second.certificate]), (second, [shared, shared])]:
        for order, member in enumerate(members):
            CertificateChainOrderModel.objects.create(
                credential=owner, primary_certificate=owner.certificate, order=order, certificate=member
            )
    data.update(first=first, second=second, shared=shared)
    return data


def test_three_level_chain_is_stored_and_shown_issuer_first(
    admin_client: Client, device_instance: dict[str, Any]
) -> None:
    """A root-first imported chain reaches issued credentials and topology in issuer order."""
    device = device_instance['device']
    root_cert, root_key = create_managed_root_ca('Chain Root')
    intermediate_cert, intermediate_key = create_managed_issuing_ca(
        issuer_private_key=root_key, issuer_cn='Chain Root', subject_cn='Chain Intermediate'
    )
    issuing_cert, issuing_key = create_managed_issuing_ca(
        issuer_private_key=intermediate_key, issuer_cn='Chain Intermediate', subject_cn='Chain Issuing'
    )
    root_ca = CaModel.create_keyless_ca('chain-root', root_cert)
    intermediate_ca = CaModel.create_keyless_ca('chain-intermediate', intermediate_cert, root_ca)
    issuing_ca = CertificateGenerator.save_issuing_ca(
        issuing_ca_cert=issuing_cert,
        chain=[root_cert, intermediate_cert],
        private_key=issuing_key,
        unique_name='chain-issuing',
        ca_type=CaModel.CaTypeChoice.LOCAL_PKCS11,
        parent_ca=intermediate_ca,
    )
    domain = device.domain
    assert domain is not None
    domain.issuing_ca = issuing_ca
    domain.save(update_fields=['issuing_ca'])
    issued = issue_test_credential(device, 'tls_client', common_name='Chain Leaf')
    names = [
        cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        for cert in issued.credential.get_certificate_chain()
    ]
    assert names == ['Chain Issuing', 'Chain Intermediate', 'Chain Root']
    detail = admin_client.get(reverse('home:device', args=[device.pk]))
    assert [member['name'] for member in detail.context['groups']['Application credentials'][0]['members']] == names
    selected = admin_client.get(reverse('home:issuance', args=[device.pk, issued.pk]))
    assert [member['name'] for member in selected.context['card']['members']] == names


def test_ordered_path_and_other_uses(admin_client: Client, paths: dict[str, Any]) -> None:
    """The selected origin stays visible and another pair is counted once for two positions."""
    first, second, shared = paths['first'], paths['second'], paths['shared']
    issuance = reverse('home:issuance', args=[paths['device'].pk, paths['issued_credential'].pk])
    response = admin_client.get(issuance, {'via': 'issuer'})
    page = BeautifulSoup(response.content, 'html.parser')
    assert page.select_one('details:not([open]) .tp-chain')
    full_details = page.select_one('a.tp-action[href*="/pki/certificates/details/"]')
    assert full_details
    assert full_details['href'].endswith(f'?credential={first.pk}&primary={first.certificate_id}')
    assert [strong.get_text(' ', strip=True) for strong in page.select('.tp-boundary .tp-node > strong')] == [
        f'Issued credential · #{paths["issued_credential"].pk}',
        f'Key and certificate record · #{first.pk}',
    ]
    assert 'Device assignment and certificate profile' in page.get_text()
    assert 'Stored certificate, chain and key reference' in page.get_text()
    assert 'Issuance ·' not in page.get_text()
    assert [member['pk'] for member in response.context['card']['members']] == [shared.pk, second.certificate_id]
    link = page.select_one('.tp-chain a')['href']
    assert link == reverse('home:path_certificate', args=[first.pk, first.certificate_id, shared.pk]) + '?via=issuer'
    certificate = admin_client.get(link)
    assert certificate.context['uses'] == [(second.pk, second.certificate_id, [1, 2], 2)]
    detail = BeautifulSoup(certificate.content, 'html.parser')
    assert detail.select_one('.tp-chain [aria-current="page"]')
    assert detail.select_one('details.tp-uses:not([open])')
    assert detail.select_one(f'.tp-trail a[href="{issuance}?via=issuer"]')
    assert paths['domain'].unique_name in detail.select_one('.tp-trail').get_text()
    assert f'Issued credential · #{paths["issued_credential"].pk}' in detail.select_one('.tp-trail').get_text()
    assert 'Issuance ·' not in detail.get_text()
    links = [link.get_text(' ', strip=True) for link in detail.select('main a.tp-action')]
    assert f'Key and certificate record · #{second.pk} ›' in links
    assert f'Primary certificate · #{second.certificate_id} ›' in links
    table = admin_client.get(certificate.context['topology_table'])
    assert list(table.context['certificates']) == [shared]
    assert reverse('home:certificate', args=[shared.pk]).encode() in table.content


def test_chain_exception_separate_from_primary(admin_client: Client, paths: dict[str, Any]) -> None:
    """An expired chain member cannot change a healthy primary's condition."""
    now = timezone.now()
    CertificateModel.objects.filter(pk=paths['shared'].pk).update(
        not_valid_before=now - timedelta(days=60), not_valid_after=now - timedelta(days=1)
    )
    response = admin_client.get(reverse('home:device', args=[paths['device'].pk]))
    page = BeautifulSoup(response.content, 'html.parser')
    card = page.select_one(f'#issuance-{paths["issued_credential"].pk} .tp-domain-link')
    assert 'Chain · 1 Expired' in card.get_text()
    assert 'Primary · Valid' in card.get_text()


def test_chain_member_uses_device_expiry_window(admin_client: Client, paths: dict[str, Any]) -> None:
    """A chain member expiring in 20 days stays valid in the 7-day device window."""
    now = timezone.now()
    CertificateModel.objects.filter(pk=paths['shared'].pk).update(
        not_valid_before=now - timedelta(days=1), not_valid_after=now + timedelta(days=20)
    )
    response = admin_client.get(reverse('home:device', args=[paths['device'].pk]))
    page = BeautifulSoup(response.content, 'html.parser')
    card = page.select_one(f'#issuance-{paths["issued_credential"].pk} .tp-domain-link')
    assert 'Chain ·' not in card.get_text()
    assert 'Primary · Valid' in card.get_text()


def test_no_origin_inference(admin_client: Client, paths: dict[str, Any]) -> None:
    """A missing device, primary or chain member cannot widen to another recorded scope."""
    first, second, shared = paths['first'], paths['second'], paths['shared']
    other = DeviceModel.objects.create(common_name='Other')
    wrong = reverse('home:issuance', args=[other.pk, paths['issued_credential'].pk])
    assert admin_client.get(wrong).status_code == HTTPStatus.NOT_FOUND
    for args in (
        [first.pk, second.certificate_id, shared.pk],
        [second.pk, second.certificate_id, first.certificate_id],
    ):
        assert admin_client.get(reverse('home:path_certificate', args=args)).status_code == HTTPStatus.NOT_FOUND
    CertificateChainOrderModel.objects.filter(credential=first).delete()
    primary = admin_client.get(
        reverse('home:path_certificate', args=[first.pk, first.certificate_id, first.certificate_id])
    )
    assert b'No chain recorded' in primary.content
    assert b'tp-chain' not in primary.content


def test_inventory_access_does_not_grant_device_uses(
    client: Client, django_user_model: Any, paths: dict[str, Any]
) -> None:
    """An auditor can inspect the certificate but cannot recover a device path via URL."""
    sign_in(client, django_user_model, 'view_audit_log')
    first, shared = paths['first'], paths['shared']
    page = client.get(reverse('home:certificate', args=[shared.pk]))
    assert page.status_code == HTTPStatus.OK
    assert page.context['matches'] == 0
    assert paths['device'].common_name.encode() not in page.content
    origin = reverse('home:path_certificate', args=[first.pk, first.certificate_id, shared.pk])
    assert client.get(origin).status_code == HTTPStatus.NOT_FOUND
    assert (
        client.get(reverse('home:issuance', args=[paths['device'].pk, paths['issued_credential'].pk])).status_code
        == HTTPStatus.FORBIDDEN
    )


def test_lifecycle_focus(admin_client: Client, paths: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """An application issuance beyond page one links to its lifecycle row."""
    monkeypatch.setattr(UIConfig, 'paginate_by', 1)
    issued = paths['second'].issued_credential
    url = reverse('home:issuance', args=[issued.device_id, issued.pk])
    table = admin_client.get(url).context['topology_table']
    assert table.endswith(f'page-a=2#issuance-{issued.pk}')
    page = BeautifulSoup(admin_client.get(table).content, 'html.parser')
    assert page.select_one(f'#issuance-{issued.pk} a[href="{url}"]')


def test_historical_pair_separate(admin_client: Client, paths: dict[str, Any]) -> None:
    """Another primary on the same credential keeps its own chain without a current issuance link."""
    first, second, shared = paths['first'], paths['second'], paths['shared']
    CertificateChainOrderModel.objects.create(
        credential=first, primary_certificate=second.certificate, order=0, certificate=shared
    )
    url = reverse('home:path_certificate', args=[first.pk, second.certificate_id, shared.pk])
    response = admin_client.get(url)
    assert 'issuance_id' not in response.context
    assert [member['pk'] for member in response.context['members']] == [shared.pk]
    assert (first.pk, first.certificate_id, [1], 2) in response.context['uses']


def test_certificate_table_scope_and_return(admin_client: Client, paths: dict[str, Any]) -> None:
    """Reset retains exact scope, downloads use the global route and details return to the stored pair."""
    shared, first = paths['shared'], paths['first']
    scope = reverse('pki:certificate-record', args=[shared.pk])
    table = admin_client.get(scope, {'common_name': 'no-match'})
    assert not table.context['certificates']
    page = BeautifulSoup(table.content, 'html.parser')
    assert page.select_one(f'form a[href="{scope}"]')
    assert page.select_one('.tp-table-select-btn')['data-tp-url'] == reverse('pki:certificates') + 'download'
    origin = reverse('home:path_certificate', args=[first.pk, first.certificate_id, shared.pk])
    certificate = BeautifulSoup(admin_client.get(origin).content, 'html.parser')
    full = reverse('pki:certificate-detail', args=[shared.pk])
    details = admin_client.get(certificate.select_one(f'main a[href^="{full}"]')['href'])
    details_page = BeautifulSoup(details.content, 'html.parser')
    assert details_page.select_one(f'main a[href="{origin}"]')
    assert details_page.select_one('main .tp-boundary')
