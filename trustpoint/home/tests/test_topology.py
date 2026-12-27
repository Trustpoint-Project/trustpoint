# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Operational navigation and relationship regression tests."""

import json
from datetime import timedelta
from http import HTTPStatus
from typing import Any

import pytest
from bs4 import BeautifulSoup
from django.contrib.auth.models import Permission
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from devices.models import DeviceModel
from home.topology_health import DeviceState
from onboarding.models import OnboardingConfigModel, OnboardingProtocol, OnboardingStatus
from pki.models import CaModel, CertificateModel, RevokedCertificateModel
from pki.tests.credential_helpers import issue_test_credential
from pki.util.x509 import CertificateGenerator
from workflows2.models import Workflow2Definition

pytestmark = pytest.mark.django_db


def sign_in(client: Client, django_user_model: Any, *permissions: str) -> None:
    """Sign in with only the requested permissions."""
    user = django_user_model.objects.create_user(username='topology')
    user.user_permissions.set(Permission.objects.filter(content_type__app_label='users', codename__in=permissions))
    client.force_login(user)


def test_overview_and_navigation(admin_client: Client) -> None:
    """Both the landing redirect and operational destinations render."""
    response = admin_client.get(reverse('home:index'), follow=True)
    assert response.status_code == HTTPStatus.OK
    assert response.redirect_chain[-1][0] == reverse('home:overview')
    page = BeautifulSoup(response.content, 'html.parser')
    assert not page.select('.tp-sidenav')
    assert page.select_one('.tp-utilities a.btn')['href'] == reverse('pki:cas')
    for route in ['management', 'workflows', 'devices', 'domains']:
        url = reverse('home:' + route)
        assert page.select_one(f'main a[href="{url}"]')
        assert admin_client.get(url).status_code == HTTPStatus.OK
    assert page.select_one(f'main a[href="{reverse("devices:devices_create")}"]')
    assert page.select_one(f'main a[href="{reverse("pki:issuing_cas-add-role_select")}"]')
    footer = page.select_one('.tp-legend')
    assert footer
    assert footer.select_one('summary')
    for label in ['Status legend', 'Critical', 'Warning', 'Valid / Active', 'Unknown / Inactive']:
        assert label in footer.get_text(' ', strip=True)
    assert 'Revoked, expired or failed record' in footer.get_text(' ', strip=True)
    assert 'pending or unverified deployment' in footer.get_text(' ', strip=True)
    assert 'pending record' not in footer.get_text(' ', strip=True)


def test_approver_only_sees_waiting(client: Client, django_user_model: Any) -> None:
    """An approver may enter the queue but cannot browse unrelated scopes."""
    sign_in(client, django_user_model, 'approve_workflows')
    response = client.get(reverse('home:overview'))
    assert response.status_code == HTTPStatus.OK
    assert reverse('workflows2:waiting-list').encode() in response.content
    assert reverse('workflows2:definitions_list').encode() not in response.content
    assert reverse('home:devices').encode() not in response.content
    for route in ['workflows', 'management', 'devices', 'domains']:
        assert client.get(reverse('home:' + route)).status_code == HTTPStatus.FORBIDDEN


def test_drill_down(admin_client: Client, tls_client_credential_instance: dict[str, Any]) -> None:
    """Follow a stored CA, domain, device and issued credential through the new pages."""
    data = tls_client_credential_instance
    ca, domain, device = data['issuing_ca'], data['domain'], data['device']
    group = admin_client.get(reverse('home:authorities', args=['issuing']))
    assert ca.unique_name.encode() in group.content
    authority = admin_client.get(reverse('home:authority', args=[ca.pk]))
    assert domain.unique_name.encode() in authority.content
    members = admin_client.get(reverse('home:domain', args=[domain.pk]))
    assert device.common_name.encode() in members.content
    assert b'Manual' in members.content
    badge = BeautifulSoup(members.content, 'html.parser').select_one('a[href*="?issuance="]')
    selected = admin_client.get(badge['href'])
    issuance = data['issued_credential'].pk
    assert BeautifulSoup(selected.content, 'html.parser').select_one(f'#issuance-{issuance} details[open]')
    missing = admin_client.get(reverse('home:device', args=[device.pk]), {'issuance': 'missing'})
    assert missing.status_code == HTTPStatus.NOT_FOUND
    detail = admin_client.get(reverse('home:device', args=[device.pk]))
    assert b'Fixture TLS Client Credential' in detail.content
    assert (
        reverse('pki:certificate-detail', args=[data['issued_credential'].credential.certificate_id]).encode()
        in detail.content
    )
    assert b'Lifecycle management' not in detail.content
    legacy = reverse('devices:devices_certificate_lifecycle_management', kwargs={'pk': device.pk})
    assert f'href="{legacy}"'.encode() not in detail.content
    assert detail.context['topology_table'] == reverse('devices:devices', query={'common_name': device.common_name})


def test_dense_device_scope(client: Client, django_user_model: Any, device_instance: dict[str, Any]) -> None:
    """Membership filters run before disclosure and carry through to the table."""
    full_count, preview_count = 26, 10
    sign_in(client, django_user_model, 'manage_devices')
    DeviceModel.objects.bulk_create([DeviceModel(common_name=f'pump-{i:02}') for i in range(full_count)])
    url = reverse('home:devices')
    response = client.get(url, {'unassigned': '1'})
    assert len(response.context['records']) == preview_count
    assert response.context['matches'] == full_count
    assert b'Show all (26)' in response.content
    for view in ('tiles', 'table'):
        assert (
            device_instance['domain'].unique_name.encode() not in client.get(url, {'show': 'all', 'view': view}).content
        )
    assert len(client.get(url, {'unassigned': '1', 'show': 'all'}).context['records']) == full_count
    result = client.get(url, {'q': 'pump-25'})
    assert b'pump-25' in result.content
    assert b'Show all' not in result.content
    assert 'Devices · 1' in result.content.decode()
    table = client.get(response.context['topology_table'])
    assert table.context['paginator'].count == full_count


def test_filtered_ca_table_keeps_children(admin_client: Client, issuing_ca_instance: dict[str, Any]) -> None:
    """A child remains visible even when its external parent is outside the scope."""
    child = issuing_ca_instance['issuing_ca']
    parent = CaModel(
        unique_name='external-parent', ca_type=CaModel.CaTypeChoice.KEYLESS, certificate=child.credential.certificate
    )
    CaModel.objects.bulk_create([parent])
    CaModel.objects.filter(pk=child.pk).update(parent_ca=parent)
    group = admin_client.get(reverse('home:authorities', args=['issuing']))
    page = BeautifulSoup(group.content, 'html.parser')
    parent_link = page.select_one(f'main a[href="{reverse("home:authority", args=[parent.pk])}"]')
    assert parent_link and not parent_link.find_parent(class_='tp-boundary')
    assert page.select_one(f'.tp-boundary a[href="{reverse("home:authority", args=[child.pk])}"]')
    url = reverse('pki:cas')
    for query in ({'scope': 'issuing'}, {'record': str(child.pk)}):
        response = admin_client.get(url, query)
        assert list(response.context['cas']) == [child]
        assert parent.unique_name.encode() in response.content
    assert admin_client.get(url, {'record': 'invalid'}).status_code == HTTPStatus.NOT_FOUND
    assert admin_client.get(url, {'scope': 'unknown'}).status_code == HTTPStatus.NOT_FOUND


def test_revoked_credential_does_not_make_device_critical(
    admin_client: Client, tls_client_credential_instance: dict[str, Any]
) -> None:
    """Revoking an old credential is normal lifecycle work, not a device health failure."""
    data = tls_client_credential_instance
    device, issued = data['device'], data['issued_credential']
    RevokedCertificateModel.objects.create(certificate=issued.credential.certificate)
    url = reverse('home:device', args=[device.pk])
    revoked_only = admin_client.get(url)
    assert revoked_only.context['device_state'] != DeviceState.CRITICAL
    assert not any('Revoked' in reason['text'] for reason in revoked_only.context['state_reasons'])

    issue_test_credential(device, 'tls_client', common_name='Replacement client')
    with_replacement = admin_client.get(url)
    assert with_replacement.context['device_state'] == DeviceState.ACTIVE
    assert not any('Revoked' in reason['text'] for reason in with_replacement.context['state_reasons'])
    active_devices = admin_client.get(reverse('home:devices'), {'state': str(DeviceState.ACTIVE.value)})
    assert device in list(active_devices.context['records'])


def test_pending_onboarding_is_neutral(admin_client: Client, domain_instance: dict[str, Any]) -> None:
    """Pending onboarding is informational and does not make the device a warning."""
    domain = domain_instance['domain']
    config = OnboardingConfigModel.objects.create(
        onboarding_protocol=OnboardingProtocol.EST_USERNAME_PASSWORD, onboarding_status=OnboardingStatus.PENDING
    )
    device = DeviceModel.objects.create(common_name='Pending pump', domain=domain, onboarding_config=config)
    detail = admin_client.get(reverse('home:device', args=[device.pk]), {'via': 'domain'})
    assert detail.context['device_state'] == DeviceState.NEUTRAL
    assert not detail.context['state_reasons']
    assert b'Pending' in detail.content
    assert b'Unknown / Inactive' in detail.content
    assert b'Neutral' not in detail.content


def test_warning_explanation_and_domain_filter(
    admin_client: Client, tls_client_credential_instance: dict[str, Any]
) -> None:
    """Domain counts open the matching warnings and the device page explains the warning."""
    data = tls_client_credential_instance
    domain, device = data['domain'], data['device']
    now = timezone.now()
    CertificateModel.objects.filter(pk=data['issued_credential'].credential.certificate_id).update(
        not_valid_before=now - timedelta(days=30), not_valid_after=now + timedelta(days=3)
    )
    page = BeautifulSoup(admin_client.get(reverse('home:domain', args=[domain.pk])).content, 'html.parser')
    link = page.select_one(f'a[href="{reverse("home:domain", args=[domain.pk])}?state={DeviceState.WARNING.value}"]')
    assert link
    filtered = admin_client.get(reverse('home:domain', args=[domain.pk]), {'state': str(DeviceState.WARNING.value)})
    assert device in list(filtered.context['records'])
    detail = admin_client.get(reverse('home:device', args=[device.pk]), {'via': 'domain'})
    assert detail.context['device_state'] == DeviceState.WARNING
    assert any(
        'Primary certificate' in reason['text'] and 'Expiring' in reason['text']
        for reason in detail.context['state_reasons']
    )
    overview = admin_client.get(reverse('home:overview'))
    assert overview.context['device_states'][DeviceState.WARNING] >= 1
    assert overview.context['devices'] >= 1
    assert b'Devices' in overview.content
    for page in (BeautifulSoup(overview.content, 'html.parser'), page):
        for link in page.select('.tp-counts a'):
            assert link.get_text(' ', strip=True) in link['aria-label']


def test_device_only_add_menu(client: Client, django_user_model: Any) -> None:
    """A device manager can add a device from Overview without seeing CA or domain actions."""
    sign_in(client, django_user_model, 'manage_devices')
    page = BeautifulSoup(client.get(reverse('home:overview')).content, 'html.parser')
    assert page.select_one(f'main a[href="{reverse("devices:devices_create")}"]')
    assert not page.select_one(f'main a[href="{reverse("pki:issuing_cas-add-role_select")}"]')
    assert not page.select_one(f'main a[href="{reverse("pki:domains-add")}"]')


def test_management_ca_add_preset(admin_client: Client) -> None:
    """The management group starts the existing CA flow with the management role selected."""
    page = BeautifulSoup(admin_client.get(reverse('home:authorities', args=['management'])).content, 'html.parser')
    expected = reverse('pki:issuing_cas-add-role_select') + '?role=management'
    link = page.select_one(f'main a[href="{expected}"]')
    assert link
    assert link['href'] == expected
    response = admin_client.get(link['href'], follow=True)
    assert response.status_code == HTTPStatus.OK
    assert response.context['management_ca']
    assert response.request['PATH_INFO'] == reverse('pki:issuing_cas-add-method_select')
    issuing = BeautifulSoup(admin_client.get(reverse('home:authorities', args=['issuing'])).content, 'html.parser')
    assert issuing.select_one(f'main a[href="{reverse("pki:issuing_cas-add-role_select")}?role=issuing"]')
    domains = BeautifulSoup(admin_client.get(reverse('home:domains')).content, 'html.parser')
    assert domains.select_one(f'main a[href="{reverse("pki:domains-add")}"]')
    devices = BeautifulSoup(admin_client.get(reverse('home:devices')).content, 'html.parser')
    assert devices.select_one(f'main a[href="{reverse("devices:devices_create")}"]')


def test_keyless_config_returns_to_topology(admin_client: Client) -> None:
    """A topology gear link keeps its origin when leaving the keyless CA configuration page."""
    cert, _ = CertificateGenerator.create_root_ca('Keyless Return Root')
    ca = CaModel.create_keyless_ca('Keyless Return Root', cert)
    external = reverse('home:authorities', args=['external'])
    group = BeautifulSoup(admin_client.get(external).content, 'html.parser')
    gear = group.select_one(f'a[href*="{reverse("pki:keyless_cas-config", args=[ca.pk])}"]')
    assert gear
    assert 'back=' in gear['href']
    assert 'Issued by' not in group.get_text(' ', strip=True)
    detail = BeautifulSoup(admin_client.get(reverse('home:authority', args=[ca.pk])).content, 'html.parser')
    assert detail.select_one(f'a[href*="{reverse("pki:keyless_cas-config", args=[ca.pk])}"][href*="back="]')
    config = admin_client.get(reverse('pki:keyless_cas-config', args=[ca.pk]), {'back': external})
    assert config.context['back_url'] == external
    page = BeautifulSoup(config.content, 'html.parser')
    assert page.select_one(f'a[href="{external}"]')
    assert page.select_one('.topology')
    assert page.select_one('main .tp-boundary')

    table_back = external + '?view=table'
    table_config = admin_client.get(reverse('pki:keyless_cas-config', args=[ca.pk]), {'back': table_back})
    assert table_config.context['back_url'] == table_back
    assert BeautifulSoup(table_config.content, 'html.parser').select_one(f'a[href="{table_back}"]')
    fallback = admin_client.get(reverse('pki:keyless_cas-config', args=[ca.pk]), {'back': 'https://evil.example/'})
    assert fallback.context['back_url'] == reverse('pki:cas')


def test_external_child_under_managed_root(admin_client: Client, issuing_ca_instance: dict[str, Any]) -> None:
    """Both external views retain matching children of managed context nodes."""
    cert, _ = CertificateGenerator.create_root_ca('External child')
    child = CaModel.create_keyless_ca('External child', cert, parent_ca=issuing_ca_instance['issuing_ca'])
    url = reverse('home:authorities', args=['external'])
    for view in ('tiles', 'table'):
        assert child.unique_name.encode() in admin_client.get(url, {'view': view}).content


def test_authority_hierarchy_shows_keyless_ancestors(admin_client: Client, issuing_ca_instance: dict[str, Any]) -> None:
    """Show the shared root, keyless intermediate and managed CA as one connected branch."""
    child = issuing_ca_instance['issuing_ca']
    root_cert, root_key = CertificateGenerator.create_root_ca('External Root')
    intermediate_cert, _ = CertificateGenerator.create_issuing_ca(root_key, 'External Root', 'External Intermediate')
    root = CaModel.create_keyless_ca('External Root', root_cert)
    intermediate = CaModel.create_keyless_ca('External Intermediate', intermediate_cert, parent_ca=root)
    CaModel.objects.filter(pk=child.pk).update(parent_ca=intermediate)
    response = admin_client.get(reverse('home:authorities', args=['issuing']))
    page = BeautifulSoup(response.content, 'html.parser')
    root_link = page.select_one(f'main a[href="{reverse("home:authority", args=[root.pk])}"]')
    intermediate_link = page.select_one(f'main a[href="{reverse("home:authority", args=[intermediate.pk])}"]')
    child_link = page.select_one(f'.tp-boundary a[href="{reverse("home:authority", args=[child.pk])}"]')
    assert root_link
    assert intermediate_link
    assert child_link
    assert root_link.find_parent(class_='tp-boundary') is None
    assert intermediate_link.find_parent(class_='tp-boundary') is None
    assert root_link.find_parent('li').select_one(f'a[href="{reverse("home:authority", args=[intermediate.pk])}"]')
    assert intermediate_link.find_parent('li').select_one(
        f'.tp-boundary a[href="{reverse("home:authority", args=[child.pk])}"]'
    )
    external_page = BeautifulSoup(
        admin_client.get(reverse('home:authorities', args=['external'])).content, 'html.parser'
    )
    assert (
        external_page.select_one(f'a[href="{reverse("home:authority", args=[root.pk])}"]')
        .find_parent('li')
        .select_one(f'a[href="{reverse("home:authority", args=[intermediate.pk])}"]')
    )
    assert 'Issued by · External Root' in external_page.get_text()
    filtered = admin_client.get(reverse('home:authorities', args=['issuing']), {'q': child.unique_name})
    page = BeautifulSoup(filtered.content, 'html.parser')
    assert page.select_one(f'main a[href="{reverse("home:authority", args=[root.pk])}"]')
    assert 'Context' in page.select_one('.tp-tree-list').get_text()


def test_domain_preview_scope(admin_client: Client, device_instance: dict[str, Any]) -> None:
    """Preview links keep the selected issuer, full membership and per-domain search."""
    domain = device_instance['domain']
    count = 26
    DeviceModel.objects.bulk_create([DeviceModel(common_name=f'line-{i:02}', domain=domain) for i in range(count)])
    DeviceModel.objects.create(common_name='line-unassigned')
    authority = admin_client.get(reverse('home:authority', args=[domain.issuing_ca_id]))
    page = BeautifulSoup(authority.content, 'html.parser')
    url = reverse('home:domain', args=[domain.pk])
    assert page.select_one('.tp-domain-link')['href'] == url + '?via=issuer'
    assert page.select_one('.tp-preview')['id'] == f'devices-{domain.pk}'
    response = admin_client.get(url, {'via': 'issuer', 'q': 'line-'})
    assert response.context['total'] == count + 1
    assert response.context['matches'] == count
    preview = BeautifulSoup(response.content, 'html.parser').select_one('.tp-device-list')
    assert preview.select_one('input[name="via"]')['value'] == 'issuer'
    destination = preview.select_one('a[href*="show=all"]')['href']
    assert destination.startswith(url + '?')
    expanded = admin_client.get(destination)
    assert len(expanded.context['records']) == count
    assert b'line-unassigned' not in expanded.content
    assert b'line-25' in expanded.content
    detail = admin_client.get(preview.select_one('.tp-node a.tp-domain-link')['href'])
    trail = BeautifulSoup(detail.content, 'html.parser').select_one('.tp-trail')
    assert trail.select_one(f'a[href="{url}?via=issuer"]')


def test_domain_only_has_no_device_preview(
    client: Client, django_user_model: Any, device_instance: dict[str, Any]
) -> None:
    """Domain access alone cannot reveal devices via a preview or a direct link."""
    sign_in(client, django_user_model, 'manage_domains')
    page = client.get(reverse('home:domains'))
    assert b'tp-preview' not in page.content
    detail = client.get(reverse('home:domain', args=[device_instance['domain'].pk]))
    assert b'tp-device-list' not in detail.content
    assert b'domain-previews.js' not in detail.content
    header = BeautifulSoup(detail.content, 'html.parser').select_one('.tp-utilities')
    assert header.select_one('button.dropdown-toggle').get_text(strip=True) == 'Global tables'


def test_severity_precedes_preview(admin_client: Client, tls_client_credential_instance: dict[str, Any]) -> None:
    """An expired primary ranks before neutral devices even outside the alphabetical preview."""
    data = tls_client_credential_instance
    device = data['device']
    DeviceModel.objects.bulk_create([DeviceModel(common_name=f'aaa-{i:02}') for i in range(25)])
    certificate = data['issued_credential'].credential.certificate
    now = timezone.now()
    CertificateModel.objects.filter(pk=certificate.pk).update(
        not_valid_before=now - timedelta(days=30), not_valid_after=now - timedelta(days=1)
    )
    url = reverse('home:devices')
    assert admin_client.get(url).context['records'][0] == device
    assert device not in admin_client.get(url, {'sort': 'name'}).context['records']
    assert list(admin_client.get(url, {'state': DeviceState.CRITICAL.value}).context['records']) == [device]
    CertificateModel.objects.filter(pk=certificate.pk).update(not_valid_after=now + timedelta(days=3))
    assert list(admin_client.get(url, {'state': DeviceState.WARNING.value}).context['records']) == [device]
    detail = admin_client.get(reverse('home:device', args=[device.pk]))
    assert detail.context['device_state'] == DeviceState.WARNING
    assert any(
        'Primary certificate' in reason['text'] and 'Expiring' in reason['text']
        for reason in detail.context['state_reasons']
    )
    assert b'Primary certificate' in detail.content
    CertificateModel.objects.filter(pk=certificate.pk).update(not_valid_after=now + timedelta(days=10))
    assert list(admin_client.get(url, {'state': DeviceState.ACTIVE.value}).context['records']) == [device]


def test_repeated_profiles_have_distinct_badges(
    admin_client: Client, tls_client_credential_instance: dict[str, Any]
) -> None:
    """The two worst issuances keep separate links and the remainder opens the complete group."""
    data = tls_client_credential_instance
    device = data['device']
    second = issue_test_credential(device, 'tls_client', common_name='Second client')
    third = issue_test_credential(device, 'tls_client', common_name='Third client')
    now = timezone.now()
    CertificateModel.objects.filter(pk=third.credential.certificate_id).update(
        not_valid_before=now - timedelta(days=30), not_valid_after=now - timedelta(days=1)
    )
    response = admin_client.get(reverse('home:devices'))
    page = BeautifulSoup(response.content, 'html.parser')
    detail = reverse('home:device', args=[device.pk])
    badges = page.select('.tp-device-list a[href*="?issuance="]')
    assert [link['href'] for link in badges] == [
        f'{detail}?issuance={pk}#issuance-{pk}' for pk in [third.pk, data['issued_credential'].pk]
    ]
    assert page.select_one(f'a[href="{detail}#credentials"]')
    group = BeautifulSoup(admin_client.get(detail).content, 'html.parser')
    assert group.select_one(f'#issuance-{second.pk}')
    assert not group.select('details[open]')


def test_table_row_links(admin_client: Client, device_instance: dict[str, Any]) -> None:
    """The three inventory tables link back to the corresponding stored objects."""
    for table, route, key in [
        ('pki:cas', 'home:authority', 'issuing_ca'),
        ('pki:domains', 'home:domain', 'domain'),
        ('devices:devices', 'home:device', 'device'),
    ]:
        page = BeautifulSoup(admin_client.get(reverse(table)).content, 'html.parser')
        target = reverse(route, args=[device_instance[key].pk])
        assert page.select_one(f'tbody a[href="{target}"]')


def test_overview_status_counts_filter_scopes(
    admin_client: Client, tls_client_credential_instance: dict[str, Any]
) -> None:
    """Overview state counts link to the matching filtered topology scopes."""
    data = tls_client_credential_instance
    domain, device, ca = data['domain'], data['device'], data['issuing_ca']
    now = timezone.now()
    CertificateModel.objects.filter(pk=data['issued_credential'].credential.certificate_id).update(
        not_valid_before=now - timedelta(days=30), not_valid_after=now + timedelta(days=3)
    )
    page = BeautifulSoup(admin_client.get(reverse('home:overview')).content, 'html.parser')
    warning = DeviceState.WARNING.value
    assert page.select_one(f'a[href="{reverse("home:domains")}?state={warning}"]')
    assert page.select_one(f'a[href="{reverse("home:devices")}?state={warning}"]')
    active = DeviceState.ACTIVE.value
    assert page.select_one(f'a[href="{reverse("home:authorities", args=["all"])}?state={active}"]')
    domains = admin_client.get(reverse('home:domains'), {'state': str(warning)})
    assert domain in list(domains.context['records'])
    devices = admin_client.get(reverse('home:devices'), {'state': str(warning)})
    assert list(devices.context['records']) == [device]
    authorities = admin_client.get(reverse('home:authorities', args=['all']), {'state': str(active)})
    assert ca in list(authorities.context['records'])
    filtered_out = admin_client.get(reverse('home:authorities', args=['all']), {'state': str(warning)})
    assert not list(filtered_out.context['records'])


def test_device_list_table_view(admin_client: Client, tls_client_credential_instance: dict[str, Any]) -> None:
    """The device list stays tiles by default and offers a filtered table view."""
    data = tls_client_credential_instance
    device, domain = data['device'], data['domain']
    url = reverse('home:devices')
    default = admin_client.get(url)
    assert default.context['list_view'] == 'tiles'
    default_page = BeautifulSoup(default.content, 'html.parser')
    assert default_page.select_one('.tp-device-grid')
    assert not default_page.select_one('.tp-device-table')

    table_response = admin_client.get(url, {'view': 'table'})
    assert table_response.context['list_view'] == 'table'
    page = BeautifulSoup(table_response.content, 'html.parser')
    assert not page.select_one('.tp-device-grid')
    table = page.select_one('.tp-device-table table')
    assert table
    assert [header.get_text(' ', strip=True) for header in table.select('thead th')] == [
        'Device',
        'Domain',
        'State',
        'Onboarding',
        'PKI',
        'Credentials',
    ]
    assert device.common_name in table.get_text(' ', strip=True)
    assert domain.unique_name in table.get_text(' ', strip=True)
    assert page.select_one('.tp-search input[name="view"][value="table"]')
    table_link = page.select_one('.tp-view-switch a[aria-current="true"]')
    assert table_link and 'view=table' in table_link['href']
    tiles_link = next(link for link in page.select('.tp-view-switch a[data-device-view]') if 'Tiles' in link.get_text())
    assert 'via=issuer' not in tiles_link['href']
    assert 'view=table' not in tiles_link['href']

    domain_response = admin_client.get(reverse('home:domain', args=[domain.pk]), {'view': 'table', 'via': 'issuer'})
    page = BeautifulSoup(domain_response.content, 'html.parser')
    table = page.select_one('.tp-device-table table')
    assert table
    assert [header.get_text(' ', strip=True) for header in table.select('thead th')] == [
        'Device',
        'State',
        'Onboarding',
        'PKI',
        'Credentials',
    ]
    assert page.select_one('.tp-search input[name="via"][value="issuer"]')
    assert page.select_one('.tp-search input[name="view"][value="table"]')
    for link in page.select('.tp-view-switch a[data-device-view]'):
        assert 'via=issuer' in link['href']
    table_link = page.select_one('.tp-view-switch a[aria-current="true"]')
    assert table_link and 'view=table' in table_link['href'] and 'via=issuer' in table_link['href']


def test_device_credentials_table_view(admin_client: Client, tls_client_credential_instance: dict[str, Any]) -> None:
    """Device credential groups switch from cards to tables and keep the selected issuance."""
    data = tls_client_credential_instance
    device, issued = data['device'], data['issued_credential']
    domain_credential = issue_test_credential(device, 'domain_credential', common_name='Domain Credential')
    url = reverse('home:device', args=[device.pk])
    default = admin_client.get(url)
    assert default.context['list_view'] == 'tiles'
    assert BeautifulSoup(default.content, 'html.parser').select_one(f'#issuance-{issued.pk}.tp-node')

    response = admin_client.get(url, {'view': 'table', 'issuance': str(issued.pk)})
    assert response.context['list_view'] == 'table'
    page = BeautifulSoup(response.content, 'html.parser')
    tables = page.select('#credentials .tp-credential-table table')
    assert len(tables) == 2
    assert [header.get_text(' ', strip=True) for header in tables[0].select('thead th')] == [
        'Credential',
        'Profile',
        'Status',
        'Certificates',
        'Actions',
    ]
    row = page.select_one(f'#issuance-{issued.pk}')
    assert row and row.name == 'tr'
    assert 'table-active' in row.get('class', [])
    assert row.select_one('details[open]')
    assert issued.common_name in row.get_text(' ', strip=True)
    assert page.select_one(f'#issuance-{domain_credential.pk}').name == 'tr'
    details = reverse('home:issuance', args=[device.pk, issued.pk])
    assert row.select_one(f'a[href^="{details}"]')
    active = page.select_one('#credentials .tp-view-switch a[aria-current="true"]')
    assert active and 'view=table' in active['href'] and f'issuance={issued.pk}' in active['href']
    tiles = next(
        link for link in page.select('#credentials .tp-view-switch a[data-device-view]') if 'Tiles' in link.get_text()
    )
    assert f'issuance={issued.pk}' in tiles['href']
    assert 'view=table' not in tiles['href']


def test_domain_and_authority_table_views(admin_client: Client, tls_client_credential_instance: dict[str, Any]) -> None:
    """Domain and CA topology scopes also switch from cards to tables."""
    data = tls_client_credential_instance
    domain, ca = data['domain'], data['issuing_ca']
    domains_url = reverse('home:domains')
    domains_table = admin_client.get(domains_url, {'view': 'table'})
    assert domains_table.context['list_view'] == 'table'
    page = BeautifulSoup(domains_table.content, 'html.parser')
    assert not page.select_one('.tp-domain')
    table = page.select_one('.tp-domain-table table')
    assert table
    assert [header.get_text(' ', strip=True) for header in table.select('thead th')] == [
        'Domain',
        'Issuer',
        'Devices',
        'State',
        'Actions',
    ]
    text = table.get_text(' ', strip=True)
    assert domain.unique_name in text and ca.unique_name in text
    assert page.select_one(f'.tp-domain-table a[href="{reverse("home:domain", args=[domain.pk])}"]')
    assert page.select_one(f'.tp-domain-table a[href="{reverse("home:authority", args=[ca.pk])}"]')

    authority_url = reverse('home:authorities', args=['issuing'])
    authority_table = admin_client.get(authority_url, {'view': 'table'})
    assert authority_table.context['list_view'] == 'table'
    page = BeautifulSoup(authority_table.content, 'html.parser')
    assert not page.select_one('.tp-tree-list')
    table = page.select_one('.tp-authority-table table')
    assert table
    assert [header.get_text(' ', strip=True) for header in table.select('thead th')] == [
        'Name',
        'Type',
        'Parent',
        'State',
        'Actions',
    ]
    assert ca.unique_name in table.get_text(' ', strip=True)
    assert page.select_one(f'.tp-authority-table a[href="{reverse("home:authority", args=[ca.pk])}"]')


def test_workflow_shortcut_create_scoped_definitions(admin_client: Client, device_instance: dict[str, Any]) -> None:
    """Device, domain, and CA pages offer the same secondary workflow shortcut."""
    data = device_instance
    device, domain, ca = data['device'], data['domain'], data['issuing_ca']
    shortcut_url = reverse('home:new_workflow')
    for route, pk, scope in (
        ('home:device', device.pk, 'device'),
        ('home:domain', domain.pk, 'domain'),
        ('home:authority', ca.pk, 'ca'),
    ):
        page = BeautifulSoup(admin_client.get(reverse(route, args=[pk])).content, 'html.parser')
        link = page.select_one(f'main a.tp-subtle[href="{shortcut_url}?scope={scope}&pk={pk}"]')
        assert link

    form_url = f'{shortcut_url}?scope=device&pk={device.pk}'
    page = BeautifulSoup(admin_client.get(form_url).content, 'html.parser')
    form = page.select_one('form.tp-workflow-form')
    assert form
    assert {option['value'] for option in form.select('select[name="trigger"] option')} == {
        'approval_enrollment',
        'email_issued',
        'email_revoked',
        'email_expiring',
        'onboarding_handover',
    }
    assert form.select_one('select[name="tool"]')
    assert 'workflow-trigger-options' in admin_client.get(form_url).content.decode()

    approval = admin_client.post(
        form_url,
        {'scope': 'device', 'pk': str(device.pk), 'trigger': 'approval_enrollment', 'tool': 'approval'},
    )
    assert approval.status_code == HTTPStatus.FOUND
    assert approval.url == reverse('home:device', args=[device.pk])
    approval_defs = Workflow2Definition.objects.filter(name__contains=device.common_name)
    assert {definition.trigger_on for definition in approval_defs} == {
        'cmp.initialization',
        'cmp.certification',
        'est.simpleenroll',
        'rest.enroll',
    }
    for definition in approval_defs:
        assert definition.enabled
        assert definition.ir_json['trigger']['sources']['device_ids'] == [str(device.pk)]

    invalid = admin_client.post(
        form_url,
        {
            'scope': 'device',
            'pk': str(device.pk),
            'trigger': 'email_issued',
            'tool': 'email',
            'recipient': 'not-an-email',
        },
    )
    assert invalid.status_code == HTTPStatus.FOUND
    assert Workflow2Definition.objects.filter(trigger_on='certificate.issued').count() == 0

    created = admin_client.post(
        form_url,
        {
            'scope': 'device',
            'pk': str(device.pk),
            'trigger': 'email_issued',
            'tool': 'email',
            'recipient': 'ops@example.com',
        },
    )
    assert created.status_code == HTTPStatus.FOUND
    email_definition = Workflow2Definition.objects.get(trigger_on='certificate.issued')
    assert email_definition.enabled
    assert email_definition.ir_json['trigger']['sources']['device_ids'] == [str(device.pk)]
    assert 'ops@example.com' in email_definition.yaml_text

    domain_form_url = f'{shortcut_url}?scope=domain&pk={domain.pk}'
    admin_client.post(
        domain_form_url,
        {'scope': 'domain', 'pk': str(domain.pk), 'template': 'email_issued', 'recipient': 'ops@example.com'},
    )
    domain_definition = Workflow2Definition.objects.get(name__contains=f'[Domain] {domain.unique_name}:')
    assert domain_definition.ir_json['trigger']['sources']['domain_ids'] == [domain.pk]

    ca_form_url = f'{shortcut_url}?scope=ca&pk={ca.pk}'
    admin_client.post(
        ca_form_url,
        {'scope': 'ca', 'pk': str(ca.pk), 'template': 'email_issued', 'recipient': 'ops@example.com'},
    )
    ca_definition = Workflow2Definition.objects.get(name__contains=f'[CA] {ca.unique_name}:')
    assert ca_definition.ir_json['trigger']['sources']['ca_ids'] == [ca.pk]


def test_workflow_shortcut_offers_and_creates_webhooks(admin_client: Client, device_instance: dict[str, Any]) -> None:
    """Device shortcuts expose the webhook tool and create a scoped webhook workflow."""
    device = device_instance['device']
    form_url = f'{reverse("home:new_workflow")}?scope=device&pk={device.pk}'
    response = admin_client.get(form_url)
    page = BeautifulSoup(response.content, 'html.parser')
    script = page.select_one('script#workflow-trigger-options')
    assert script
    triggers = {item['key']: item for item in json.loads(script.string)}
    for trigger_key in ('email_issued', 'email_revoked', 'email_expiring', 'onboarding_handover'):
        tools = {tool['key']: tool for tool in triggers[trigger_key]['tools']}
        assert 'webhook' in tools
        assert tools['webhook']['requires_webhook_url'] is True

    created = admin_client.post(
        form_url,
        {
            'scope': 'device',
            'pk': str(device.pk),
            'trigger': 'email_issued',
            'tool': 'webhook',
            'webhook_url': 'http://10.0.0.5/hook',
        },
    )
    assert created.status_code == HTTPStatus.FOUND
    assert created.url == reverse('home:device', args=[device.pk])
    definition = Workflow2Definition.objects.get(name__contains='Webhook on credential issued')
    assert definition.enabled
    assert definition.ir_json['trigger']['sources']['device_ids'] == [str(device.pk)]
    assert definition.ir_json['workflow']['steps']['call']['type'] == 'webhook'
    assert 'http://10.0.0.5/hook' in definition.yaml_text


def test_workflows_require_manage_workflows(
    client: Client, django_user_model: Any, device_instance: dict[str, Any]
) -> None:
    """Inventory access alone does not expose or create workflow definitions."""
    device = device_instance['device']
    sign_in(client, django_user_model, 'manage_devices')
    page = BeautifulSoup(client.get(reverse('home:device', args=[device.pk])).content, 'html.parser')
    assert not page.select_one('main a.tp-subtle')
    response = client.post(
        f'{reverse("home:new_workflow")}?scope=device&pk={device.pk}',
        {'template': 'approval_enrollment'},
    )
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert not Workflow2Definition.objects.exists()


def test_devices_table_manage_links_to_topology(admin_client: Client, device_instance: dict[str, Any]) -> None:
    """The devices table Manage button opens the new device topology."""
    device = device_instance['device']
    page = BeautifulSoup(admin_client.get(reverse('devices:devices')).content, 'html.parser')
    assert page.select_one(f'a.tp-table-btn[href="{reverse("home:device", args=[device.pk])}"]')


def test_management_pages_do_not_poll(admin_client: Client) -> None:
    """Management pages do not include the topology auto-refresh script."""
    response = admin_client.get(reverse('management:notifications'))
    assert response.status_code == HTTPStatus.OK
    assert b'topology-state.js' not in response.content
    assert b'data-auto-poll' not in response.content
