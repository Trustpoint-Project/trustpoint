# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Record summaries and contextual settings."""

from datetime import timedelta
from http import HTTPStatus
from typing import Any

import pytest
from bs4 import BeautifulSoup
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from devices.models import DeviceModel
from home.tests.test_topology import sign_in
from home.topology_health import DeviceState
from home.topology_summaries import authority_summaries
from management.models import NotificationModel, NotificationStatus, SecurityConfig
from pki.models import CaModel, CertificateModel, DomainModel, RevokedCertificateModel
from pki.models.crl import CrlModel
from pki.util.x509 import CertificateGenerator

pytestmark = pytest.mark.django_db


def test_crl_state_and_domain_source(admin_client: Client, domain_instance: dict[str, Any]) -> None:
    """An issuer's CRL can require attention without any member device."""
    ca = domain_instance['issuing_ca']
    records = CaModel.objects.filter(pk=ca.pk)
    records.update(crl_cycle_enabled=True)
    CrlModel.objects.filter(ca=ca).update(is_active=False)
    now = timezone.now()
    assert authority_summaries(records, now)[ca.pk].state == DeviceState.WARNING
    CrlModel.objects.bulk_create(
        [CrlModel(ca=ca, this_update=now - timedelta(days=1), next_update=now, crl_pem='test')]
    )
    url = reverse('home:domain', args=[domain_instance['domain'].pk])
    summary = admin_client.get(url).context['summary']
    assert summary.issuer == DeviceState.CRITICAL
    assert summary.state == DeviceState.CRITICAL
    assert not summary.devices
    CrlModel.objects.filter(ca=ca).update(next_update=None)
    assert authority_summaries(records, now)[ca.pk].state == DeviceState.NEUTRAL
    CrlModel.objects.filter(ca=ca).update(is_active=False)
    records.update(is_active=False)
    assert authority_summaries(records, now)[ca.pk].state == DeviceState.NEUTRAL


def test_filtered_domain_counts(admin_client: Client, tls_client_credential_instance: dict[str, Any]) -> None:
    """A search cannot remove an expired primary from the domain summary or alter CA status."""
    data = tls_client_credential_instance
    domain = data['domain']
    DeviceModel.objects.bulk_create([DeviceModel(common_name=f'pump-{i}', domain=domain) for i in range(26)])
    now = timezone.now()
    CertificateModel.objects.filter(pk=data['issued_credential'].credential.certificate_id).update(
        not_valid_before=now - timedelta(days=60), not_valid_after=now - timedelta(days=1)
    )
    response = admin_client.get(reverse('home:domain', args=[domain.pk]), {'q': 'pump-'})
    summary = response.context['summary']
    assert summary.devices == {DeviceState.CRITICAL: 1, DeviceState.NEUTRAL: 26}
    assert summary.state == DeviceState.CRITICAL
    assert summary.issuer != DeviceState.CRITICAL
    assert len(response.context['device_rows']) == 10
    overview = admin_client.get(reverse('home:overview'))
    assert overview.context['domain_states'][DeviceState.CRITICAL] == 1
    assert DeviceState.CRITICAL not in overview.context['issuing_states']


def test_restricted_domain_summary(client: Client, django_user_model: Any, device_instance: dict[str, Any]) -> None:
    """A domain-only operator learns no counts or states from hidden inventories."""
    sign_in(client, django_user_model, 'manage_domains')
    summary = client.get(reverse('home:domain', args=[device_instance['domain'].pk])).context['summary']
    assert summary.issuer is None
    assert not summary.devices
    assert summary.state == DeviceState.NEUTRAL
    panel = reverse('home:configure_ca', args=[device_instance['issuing_ca'].pk])
    assert client.get(panel).status_code == HTTPStatus.FORBIDDEN
    assert client.post(panel, {}).status_code == HTTPStatus.FORBIDDEN


def test_ca_settings_panel(admin_client: Client, issuing_ca_instance: dict[str, Any]) -> None:
    """Reject an invalid interval and retain the other values before saving through the PKI handler."""
    SecurityConfig.objects.create(allow_self_signed_ca=True)
    ca = issuing_ca_instance['issuing_ca']
    url = reverse('home:configure_ca', args=[ca.pk])
    assert b'tp-panel-form' in admin_client.get(url).content
    data = {'crl_cycle_interval_hours': '0.01', 'crl_validity_hours': '23', 'auto_crl_on_revocation_enabled': 'on'}
    invalid = admin_client.post(url, data)
    assert invalid.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    page = BeautifulSoup(invalid.content, 'html.parser')
    assert page.select_one('[name=crl_cycle_interval_hours][aria-invalid=true]')
    assert page.select_one('[name=crl_validity_hours]')['value'] == '23'
    assert '5 minutes' in page.get_text()
    data['crl_cycle_interval_hours'] = '12'
    assert admin_client.post(url, data).status_code == HTTPStatus.NO_CONTENT
    ca.refresh_from_db()
    assert ca.crl_cycle_interval_hours == 12
    assert ca.auto_crl_on_revocation_enabled
    CaModel.objects.filter(pk=ca.pk).update(is_active=False)
    assert admin_client.post(url, data).status_code == HTTPStatus.NOT_FOUND


def test_domain_settings_panel(admin_client: Client, domain_instance: dict[str, Any]) -> None:
    """Send all profile choices to the existing audited domain handler."""
    domain = domain_instance['domain']
    url = reverse('home:configure_domain', args=[domain.pk])
    page = BeautifulSoup(admin_client.get(url).content, 'html.parser')
    assert page.select_one('[name=organization]')
    assert page.select_one('[name=domain_credential_profile]')
    response = admin_client.post(url, {'organization': 'unknown'})
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert response.json()['errors']
    data = {field['name']: 'on' for field in page.select('input[checked]')}
    assert admin_client.post(url, data).status_code == HTTPStatus.NO_CONTENT


@pytest.mark.parametrize(
    'kind', [CaModel.CaTypeChoice.KEYLESS, CaModel.CaTypeChoice.REMOTE_CMP_RA, CaModel.CaTypeChoice.REMOTE_EST_RA]
)
def test_external_and_ra_use_direct_certificate(
    admin_client: Client, issuing_ca_instance: dict[str, Any], kind: CaModel.CaTypeChoice
) -> None:
    """The direct certificate is comparable, but local CRL generation is never offered."""
    cert = issuing_ca_instance['issuing_ca'].credential.certificate
    ca = CaModel(unique_name='direct', ca_type=kind, certificate=cert, crl_cycle_enabled=True)
    CaModel.objects.bulk_create([ca])
    summary = authority_summaries(CaModel.objects.filter(pk=ca.pk), timezone.now())[ca.pk]
    assert summary.state == DeviceState.ACTIVE
    assert not summary.crl
    detail = admin_client.get(reverse('home:authority', args=[ca.pk]))
    url = reverse('home:configure_ca', args=[ca.pk])
    assert f'data-panel="{url}"'.encode() not in detail.content
    create = reverse('home:create_domain', args=[ca.pk])
    assert (create.encode() in detail.content) == (kind != CaModel.CaTypeChoice.KEYLESS)
    assert admin_client.get(url).status_code == HTTPStatus.NOT_FOUND
    assert admin_client.post(url, {}).status_code == HTTPStatus.NOT_FOUND


def test_empty_ra_has_unknown_health(admin_client: Client) -> None:
    """A pending remote CA has no positive evidence before its certificate is recorded."""
    ca = CaModel(unique_name='Awaiting', ca_type=CaModel.CaTypeChoice.REMOTE_EST_RA)
    CaModel.objects.bulk_create([ca])
    assert admin_client.get(reverse('home:overview')).context['issuing_states'] == {DeviceState.NEUTRAL: 1}
    page = admin_client.get(reverse('home:authorities', args=['issuing']))
    assert b'Unknown' in page.content


def test_authority_warning_links_to_notifications(admin_client: Client, issuing_ca_instance: dict[str, Any]) -> None:
    """A CA warning opens its single notification or the CA-filtered notification table."""
    ca = issuing_ca_instance['issuing_ca']
    records = CaModel.objects.filter(pk=ca.pk)
    records.update(crl_cycle_enabled=True)
    CrlModel.objects.filter(ca=ca).update(is_active=False)
    first = NotificationModel.objects.create(
        notification_source=NotificationModel.NotificationSource.ISSUING_CA,
        notification_type=NotificationModel.NotificationTypes.WARNING,
        message_type=NotificationModel.NotificationMessageType.CRL_EXPIRING,
        message_data={'ca_name': ca.unique_name, 'next_update': '2026-12-31 00:00:00'},
        issuing_ca=ca,
    )
    url = reverse('home:authority', args=[ca.pk])
    response = admin_client.get(url)
    assert response.context['health'].state == DeviceState.WARNING
    assert response.context['health_notification_url'] == reverse(
        'management:notification_details', args=[first.pk], query={'next': url}
    )
    assert b'Notifications (1)' in response.content

    second = NotificationModel.objects.create(
        notification_source=NotificationModel.NotificationSource.ISSUING_CA,
        notification_type=NotificationModel.NotificationTypes.WARNING,
        message_type=NotificationModel.NotificationMessageType.CRL_EXPIRED,
        message_data={'ca_name': ca.unique_name, 'next_update': '2026-12-20 00:00:00'},
        issuing_ca=ca,
    )
    domain = DomainModel.objects.create(unique_name='CA domain', issuing_ca=ca)
    second.domain = domain
    second.save(update_fields=['domain'])
    other_cert, _ = CertificateGenerator.create_root_ca('Other CA')
    other_ca = CaModel.create_keyless_ca('Other CA', other_cert)
    NotificationModel.objects.create(
        notification_source=NotificationModel.NotificationSource.ISSUING_CA,
        notification_type=NotificationModel.NotificationTypes.WARNING,
        message_type=NotificationModel.NotificationMessageType.CRL_EXPIRED,
        message_data={'ca_name': other_ca.unique_name, 'next_update': '2026-12-20 00:00:00'},
        issuing_ca=other_ca,
    )
    response = admin_client.get(url)
    filtered = reverse('management:notifications', query={'issuing_ca': ca.pk})
    assert response.context['health_notification_count'] == 2
    assert response.context['health_notification_url'] == filtered
    assert b'Notifications (2)' in response.content
    notifications = admin_client.get(filtered)
    assert {item.pk for item in notifications.context['notifications']} == {first.pk, second.pk}
    filtered_page = BeautifulSoup(notifications.content, 'html.parser')
    assert 'Filtered by issuing CA' in filtered_page.get_text(' ', strip=True)
    assert ca.unique_name in filtered_page.get_text(' ', strip=True)
    assert 'CA domain' in filtered_page.get_text(' ', strip=True)
    clear = filtered_page.find('a', string=lambda text: text and 'Clear filter' in text)
    assert clear and 'issuing_ca' not in clear['href']
    detail_link = filtered_page.select_one(f'a[href^="{reverse("management:notification_details", args=[first.pk])}?"]')
    assert detail_link
    details = admin_client.get(detail_link['href'])
    details_page = BeautifulSoup(details.content, 'html.parser')
    assert details_page.select_one(f'a.tp-action[href="{filtered}"]')
    toggle_form = details_page.select_one(
        f'form[action="{reverse("management:notification_toggle_read", args=[first.pk])}"]'
    )
    assert toggle_form
    assert toggle_form.select_one('input[name="next"]')['value'] == filtered
    toggle = admin_client.post(reverse('management:notification_toggle_read', args=[first.pk]), {'next': filtered})
    assert toggle.status_code == HTTPStatus.FOUND
    assert toggle.url == filtered
    assert filtered_page.select_one('form[action*="refresh"] input[name="next"]')['value'] == filtered
    mark_all = admin_client.post(filtered, {'mark_all_read': '1', 'next': filtered})
    assert mark_all.status_code == HTTPStatus.FOUND
    assert mark_all.url == filtered
    assert details_page.select_one(f'a[href="{reverse("home:authority", args=[ca.pk])}"]')
    assert details_page.select_one('main .tp-boundary')
    authority_page = BeautifulSoup(admin_client.get(url).content, 'html.parser')
    assert [tag.name for tag in authority_page.select('h1, h2')][0] == 'h1'


def test_authority_warning_without_notification_links_to_filtered_list(
    admin_client: Client, issuing_ca_instance: dict[str, Any]
) -> None:
    """A CA warning stays clickable when its notification check has not created a row yet."""
    ca = issuing_ca_instance['issuing_ca']
    CaModel.objects.filter(pk=ca.pk).update(crl_cycle_enabled=True)
    CrlModel.objects.filter(ca=ca).delete()
    response = admin_client.get(reverse('home:authority', args=[ca.pk]))
    filtered = reverse('management:notifications', query={'issuing_ca': ca.pk})
    assert response.context['health'].state == DeviceState.WARNING
    assert response.context['health_notification_url'] == filtered
    assert response.context['health_notification_count'] == 0
    page = BeautifulSoup(response.content, 'html.parser')
    link = page.select_one(f'main a.tp-action[href="{filtered}"]')
    assert link
    assert 'Notifications' in link.get_text()
    assert 'Notifications (0)' not in link.get_text()

    filtered_response = admin_client.get(filtered)
    assert filtered_response.context['issuing_ca_health'].state == DeviceState.WARNING
    filtered_page = BeautifulSoup(filtered_response.content, 'html.parser')
    alert = filtered_page.select_one('.alert-warning')
    assert alert
    text = alert.get_text(' ', strip=True)
    assert 'Current CA warning' in text
    assert ca.unique_name in text
    assert 'Missing active CRL' in text
    assert 'No notifications available.' in filtered_page.get_text(' ', strip=True)
    assert admin_client.get(reverse('management:notifications')).context['issuing_ca_health'] is None


def test_notification_filters_accept_multiple_values(admin_client: Client) -> None:
    """Repeated severity and source query values combine with OR semantics."""
    created = [
        NotificationModel.objects.create(
            notification_source=NotificationModel.NotificationSource.SYSTEM,
            notification_type=NotificationModel.NotificationTypes.CRITICAL,
            message_type=NotificationModel.NotificationMessageType.CRL_EXPIRING,
            message_data={'ca_name': 'CA 1', 'next_update': '2026-12-31 00:00:00'},
        ),
        NotificationModel.objects.create(
            notification_source=NotificationModel.NotificationSource.DOMAIN,
            notification_type=NotificationModel.NotificationTypes.WARNING,
            message_type=NotificationModel.NotificationMessageType.CRL_EXPIRED,
            message_data={'ca_name': 'CA 2', 'next_update': '2026-12-20 00:00:00'},
        ),
        NotificationModel.objects.create(
            notification_source=NotificationModel.NotificationSource.DEVICE,
            notification_type=NotificationModel.NotificationTypes.INFO,
            message_type=NotificationModel.NotificationMessageType.CRL_MISSING,
            message_data={'ca_name': 'CA 3'},
        ),
    ]
    response = admin_client.get(
        reverse('management:notifications'),
        {'notification_type': ['CRI', 'WAR'], 'notification_source': ['S', 'D']},
    )
    assert {item.pk for item in response.context['notifications']} == {created[0].pk, created[1].pk}
    assert response.context['selected_notification_types'] == {'CRI', 'WAR'}
    assert response.context['selected_notification_sources'] == {'S', 'D'}


def test_notification_list_table_and_tiles_views_preserve_unread_filter(admin_client: Client) -> None:
    """The notifications list switches between table and tiles without losing filters."""
    unread = NotificationModel.objects.create(
        notification_source=NotificationModel.NotificationSource.SYSTEM,
        notification_type=NotificationModel.NotificationTypes.WARNING,
        message_type=NotificationModel.NotificationMessageType.CRL_EXPIRING,
        message_data={'ca_name': 'Unread CA', 'next_update': '2026-12-31 00:00:00'},
    )
    read = NotificationModel.objects.create(
        notification_source=NotificationModel.NotificationSource.DOMAIN,
        notification_type=NotificationModel.NotificationTypes.INFO,
        message_type=NotificationModel.NotificationMessageType.CRL_MISSING,
        message_data={'ca_name': 'Read CA'},
    )
    new, _ = NotificationStatus.objects.get_or_create(status=NotificationStatus.StatusChoices.NEW)
    unread.statuses.add(new)

    url = reverse('management:notifications')
    table = admin_client.get(url, {'unread_only': '1'})
    assert table.context['list_view'] == 'table'
    assert [item.pk for item in table.context['notifications']] == [unread.pk]
    table_page = BeautifulSoup(table.content, 'html.parser')
    assert table_page.select_one('.table-responsive table')
    assert not table_page.select_one('.tp-notification-grid')
    tiles_link = next(
        link for link in table_page.select('.tp-row .btn-group a') if link.get_text(strip=True) == 'Tiles'
    )
    assert 'unread_only=1' in str(tiles_link['href'])
    assert 'view=tiles' in str(tiles_link['href'])

    tiles = admin_client.get(tiles_link['href'])
    assert tiles.context['list_view'] == 'tiles'
    assert [item.pk for item in tiles.context['notifications']] == [unread.pk]
    assert read.pk not in [item.pk for item in tiles.context['notifications']]
    tiles_page = BeautifulSoup(tiles.content, 'html.parser')
    grid = tiles_page.select_one('.tp-notification-grid')
    assert grid
    assert len(grid.select('.tp-node')) == 1
    details_url = reverse('management:notification_details', args=[unread.pk])
    assert grid.select_one(f'a[href^="{details_url}"]')
    assert tiles_page.select_one('form[role="search"] input[name="view"][value="tiles"]')
    table_link = next(
        link for link in tiles_page.select('.tp-row .btn-group a') if link.get_text(strip=True) == 'Table'
    )
    assert 'unread_only=1' in str(table_link['href'])
    assert 'view=tiles' not in str(table_link['href'])
    assert admin_client.get(table_link['href']).context['list_view'] == 'table'


def test_notification_filter_rejects_huge_ca_key(admin_client: Client) -> None:
    """An oversized issuing CA query value is ignored instead of raising a 500."""
    response = admin_client.get(reverse('management:notifications'), {'issuing_ca': '9' * 5000})
    assert response.status_code == HTTPStatus.OK
    assert response.context['issuing_ca_filter'] is None


def test_scoped_table_resets_and_crl_return_link(admin_client: Client, domain_instance: dict[str, Any]) -> None:
    """Scoped table Reset keeps the object scope, and CRLs link back to their CA topology."""
    ca = domain_instance['issuing_ca']
    domain = domain_instance['domain']

    def reset_href(url: str, query: dict[str, str]) -> str:
        page = BeautifulSoup(admin_client.get(url, query).content, 'html.parser')
        link = page.find('a', string=lambda text: text and 'Reset' in text)
        assert link
        return str(link['href'])

    assert 'scope=issuing' in reset_href(reverse('pki:cas'), {'scope': 'issuing'})
    assert f'record={ca.pk}' in reset_href(reverse('pki:cas'), {'record': str(ca.pk)})
    assert f'issuing_ca={ca.pk}' in reset_href(reverse('pki:domains'), {'issuing_ca': str(ca.pk)})
    assert f'domain={domain.pk}' in reset_href(reverse('devices:devices'), {'domain': str(domain.pk)})
    assert 'unassigned=true' in reset_href(reverse('devices:devices'), {'unassigned': 'true'})
    assert f'ca={ca.pk}' in reset_href(reverse('pki:crls'), {'ca': str(ca.pk)})
    crls = BeautifulSoup(admin_client.get(reverse('pki:crls'), {'ca': str(ca.pk)}).content, 'html.parser')
    assert crls.select_one(f'main a.tp-action[href="{reverse("home:authority", args=[ca.pk])}"]')


def test_authority_notification_link_requires_permission(
    client: Client, django_user_model: Any, issuing_ca_instance: dict[str, Any]
) -> None:
    """CA access alone does not expose notification destinations."""
    ca = issuing_ca_instance['issuing_ca']
    CaModel.objects.filter(pk=ca.pk).update(crl_cycle_enabled=True)
    CrlModel.objects.filter(ca=ca).update(is_active=False)
    NotificationModel.objects.create(
        notification_source=NotificationModel.NotificationSource.ISSUING_CA,
        notification_type=NotificationModel.NotificationTypes.WARNING,
        message_type=NotificationModel.NotificationMessageType.CRL_EXPIRING,
        message_data={'ca_name': ca.unique_name, 'next_update': '2026-12-31 00:00:00'},
        issuing_ca=ca,
    )
    sign_in(client, django_user_model, 'manage_cas')
    response = client.get(reverse('home:authority', args=[ca.pk]))
    assert response.status_code == HTTPStatus.OK
    assert 'health_notification_url' not in response.context
    assert b'Notifications (1)' not in response.content


def test_domain_issuer_links_to_its_notification(admin_client: Client, domain_instance: dict[str, Any]) -> None:
    """A critical issuer on a domain page explains its source and links to the notification."""
    ca = domain_instance['issuing_ca']
    domain = domain_instance['domain']
    now = timezone.now()
    CaModel.objects.filter(pk=ca.pk).update(crl_cycle_enabled=True)
    CrlModel.objects.filter(ca=ca).update(is_active=False)
    CrlModel.objects.bulk_create(
        [
            CrlModel(
                ca=ca,
                this_update=now - timedelta(days=2),
                next_update=now - timedelta(seconds=1),
                crl_pem='test',
            )
        ]
    )
    notification = NotificationModel.objects.create(
        notification_source=NotificationModel.NotificationSource.ISSUING_CA,
        notification_type=NotificationModel.NotificationTypes.CRITICAL,
        message_type=NotificationModel.NotificationMessageType.CRL_EXPIRED,
        message_data={'ca_name': ca.unique_name, 'next_update': '2026-12-26 00:00:00'},
        issuing_ca=ca,
        domain=domain,
    )
    url = reverse('home:domain', args=[domain.pk])
    response = admin_client.get(url)
    summary = response.context['summary']
    assert summary.issuer == DeviceState.CRITICAL
    assert summary.state == DeviceState.CRITICAL
    assert summary.issuer_crl == 'Expired'
    detail = reverse('management:notification_details', args=[notification.pk], query={'next': url})
    assert summary.issuer_notification_url == detail
    page = BeautifulSoup(response.content, 'html.parser')
    link = page.select_one(f'.tp-domain-health a.tp-action[href="{detail}"]')
    assert link
    assert 'Notifications (1)' in ' '.join(link.get_text(' ', strip=True).split())
    health = ' '.join(page.select_one('.tp-domain-health').get_text(' ', strip=True).split())
    assert 'Issuer Critical' in health
    assert 'Certificate · Valid' in health
    assert 'CRL · Expired' in health
    assert 'Domain · Critical' not in page.get_text(' ', strip=True)


def test_domain_issuer_multiple_notifications_link_to_filtered_list(
    admin_client: Client, domain_instance: dict[str, Any]
) -> None:
    """Multiple open issuer notifications for a domain open the CA-filtered list."""
    ca = domain_instance['issuing_ca']
    domain = domain_instance['domain']
    CrlModel.objects.filter(ca=ca).update(is_active=False)
    CaModel.objects.filter(pk=ca.pk).update(crl_cycle_enabled=True)
    for message_type in (
        NotificationModel.NotificationMessageType.CRL_EXPIRING,
        NotificationModel.NotificationMessageType.CRL_EXPIRED,
    ):
        NotificationModel.objects.create(
            notification_source=NotificationModel.NotificationSource.ISSUING_CA,
            notification_type=NotificationModel.NotificationTypes.WARNING,
            message_type=message_type,
            message_data={'ca_name': ca.unique_name, 'next_update': '2026-12-31 00:00:00'},
            issuing_ca=ca,
            domain=domain,
        )
    url = reverse('home:domain', args=[domain.pk])
    summary = admin_client.get(url).context['summary']
    assert summary.issuer == DeviceState.WARNING
    assert summary.issuer_notification_count == len(NotificationModel.objects.filter(domain=domain))
    assert summary.issuer_notification_url == reverse('management:notifications', query={'issuing_ca': ca.pk})
    page = BeautifulSoup(admin_client.get(url).content, 'html.parser')
    assert page.select_one(f'a.tp-action[href="{summary.issuer_notification_url}"]')
    assert b'Notifications (2)' in admin_client.get(url).content


def test_domain_notification_link_requires_permission(
    client: Client, django_user_model: Any, domain_instance: dict[str, Any]
) -> None:
    """Domain and CA access alone do not expose notification destinations."""
    ca = domain_instance['issuing_ca']
    domain = domain_instance['domain']
    CaModel.objects.filter(pk=ca.pk).update(crl_cycle_enabled=True)
    CrlModel.objects.filter(ca=ca).update(is_active=False)
    NotificationModel.objects.create(
        notification_source=NotificationModel.NotificationSource.ISSUING_CA,
        notification_type=NotificationModel.NotificationTypes.WARNING,
        message_type=NotificationModel.NotificationMessageType.CRL_MISSING,
        message_data={'ca_name': ca.unique_name},
        issuing_ca=ca,
        domain=domain,
    )
    sign_in(client, django_user_model, 'manage_domains', 'manage_cas')
    response = client.get(reverse('home:domain', args=[domain.pk]))
    assert response.status_code == HTTPStatus.OK
    assert response.context['summary'].issuer_notification_url is None
    assert b'Notifications (1)' not in response.content


def test_revoked_credential_does_not_make_domain_critical(
    admin_client: Client, tls_client_credential_instance: dict[str, Any]
) -> None:
    """A revoked device credential is lifecycle history, not a critical domain failure."""
    data = tls_client_credential_instance
    RevokedCertificateModel.objects.create(certificate=data['issued_credential'].credential.certificate)
    response = admin_client.get(reverse('home:domain', args=[data['domain'].pk]))
    summary = response.context['summary']
    assert summary.devices.get(DeviceState.CRITICAL, 0) == 0
