# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Scope binding, creation permissions and filtered result disclosure."""

from http import HTTPStatus
from typing import Any

import pytest
from bs4 import BeautifulSoup
from django.test import Client
from django.urls import reverse

from agents.models import TrustpointAgent
from devices.models import DeviceModel, NoOnboardingPkiProtocol
from home.tests.test_topology import sign_in
from management.models import SecurityConfig
from onboarding.models import OnboardingPkiProtocol, OnboardingProtocol
from pki.models import CaModel, DomainModel

pytestmark = pytest.mark.django_db

PANEL = {'X-Topology-Panel': '1'}


def test_domain_from_issuer(admin_client: Client, issuing_ca_instance: dict[str, Any]) -> None:
    """The selected CA remains fixed even if the submitted selector was replaced."""
    ca = issuing_ca_instance['issuing_ca']
    url = reverse('home:create_domain', args=[ca.pk])
    response = admin_client.get(url, headers=PANEL)
    page = BeautifulSoup(response.content, 'html.parser')
    assert page.select_one('[name=issuing_ca][disabled] option[selected]')['value'] == str(ca.pk)
    response = admin_client.post(url, {'unique_name': 'Assembly', 'issuing_ca': '9999999'}, headers=PANEL)
    assert response.status_code == HTTPStatus.CREATED
    domain = DomainModel.objects.get(pk=response.json()['created'])
    assert domain.issuing_ca_id == ca.pk
    detail = admin_client.get(reverse('home:authority', args=[ca.pk]), {'focus': domain.pk, 'q': 'unrelated'})
    assert detail.context['excluded']
    assert detail.context['matches'] == 0
    assert b'Clear filter and reveal' in detail.content
    CaModel.objects.filter(pk=ca.pk).update(is_active=False)
    assert admin_client.post(url, {'unique_name': 'Rejected'}).status_code == HTTPStatus.NOT_FOUND


@pytest.mark.parametrize('method', ['manual', 'onboarding', 'gds', 'agent'])
def test_device_form_scope(admin_client: Client, domain_instance: dict[str, Any], method: str) -> None:
    """All setup methods require the active domain on both requests."""
    domain = domain_instance['domain']
    url = reverse('home:create_device', args=[domain.pk, method])
    page = BeautifulSoup(admin_client.get(url, headers=PANEL).content, 'html.parser')
    assert page.select_one('[name=domain][disabled] option[selected]')['value'] == str(domain.pk)
    assert not page.select_one('.tp-panel-form [type=submit]')
    invalid = admin_client.post(url, {}, headers=PANEL)
    assert invalid.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert 'common_name' in invalid.json()['fields']
    DomainModel.objects.filter(pk=domain.pk).update(is_active=False)
    assert admin_client.post(url, {}).status_code == HTTPStatus.NOT_FOUND


def test_new_agent_via_domain_device_menu(admin_client: Client, domain_instance: dict[str, Any]) -> None:
    """The domain + Device menu offers 1-to-1 agent creation bound to that domain."""
    domain = domain_instance['domain']
    SecurityConfig.objects.create(permitted_onboarding_protocols=[OnboardingProtocol.REST_USERNAME_PASSWORD.value])
    detail = admin_client.get(reverse('home:domain', args=[domain.pk]))
    url = reverse('home:create_device', args=[domain.pk, 'agent'])
    page = BeautifulSoup(detail.content, 'html.parser')
    assert page.select_one(f'#add-agent[data-panel="{url}"]')
    response = admin_client.post(
        url,
        {
            'domain': '9999999',
            'common_name': 'agent-one',
            'serial_number': 'SN-AGENT',
            'agent_os_path': '/var/lib/trustpoint',
            'onboarding_protocol': str(OnboardingProtocol.REST_USERNAME_PASSWORD.value),
            'onboarding_pki_protocols': [str(OnboardingPkiProtocol.REST.value)],
        },
        headers=PANEL,
    )
    assert response.status_code == HTTPStatus.CREATED
    device = DeviceModel.objects.get(common_name='agent-one')
    assert device.device_type == DeviceModel.DeviceType.AGENT_ONE_TO_ONE
    assert device.domain_id == domain.pk
    agent = TrustpointAgent.objects.get(device=device)
    assert agent.os_path == '/var/lib/trustpoint'
    setup = reverse('devices:devices_agent_setup_profile_help', kwargs={'pk': device.pk})
    detail_url = reverse('home:device', args=[device.pk])
    detail = admin_client.get(detail_url)
    assert setup.encode() in detail.content
    detail_page = BeautifulSoup(detail.content, 'html.parser')
    assert detail_page.select_one(f'.tp-device-links a[href="{reverse("devices:agents")}"]')
    assert detail_page.select_one('.tp-device-links a[href="#agent"]')
    agent_section = detail_page.select_one('#agent')
    assert agent_section
    assert agent.agent_id in agent_section.get_text(' ', strip=True)
    assert agent_section.select_one(f'a[href="{reverse("agents:assigned-profiles-create", args=[agent.pk])}"]')
    assert agent_section.select_one(f'a[href="{reverse("agents:profiles")}"]')

    legacy_agents = admin_client.get(reverse('devices:agents'))
    assert legacy_agents.status_code == HTTPStatus.FOUND
    assert legacy_agents.url == f'{reverse("home:devices")}?type={DeviceModel.DeviceType.AGENT_ONE_TO_ONE.value}'

    inventory = admin_client.get(reverse('home:devices'))
    inventory_page = BeautifulSoup(inventory.content, 'html.parser')
    assert inventory_page.select_one(f'a[href="{detail_url}"]')
    assert inventory_page.select_one('.tp-device-grid .badge')
    assert inventory_page.select_one('.tp-device-grid a[href$="#agent"]')
    assert inventory_page.select_one(f'a[href="{reverse("agents:profiles")}"]')
    assert inventory_page.select_one(f'a[href="{reverse("devices:agents_create_one_to_one")}"]')
    filtered = admin_client.get(
        reverse('home:devices'), {'type': str(DeviceModel.DeviceType.AGENT_ONE_TO_ONE.value), 'view': 'table'}
    )
    filtered_page = BeautifulSoup(filtered.content, 'html.parser')
    row = filtered_page.select_one(f'a[href="{detail_url}"]')
    assert row
    assert filtered_page.select_one('a[href$="#agent"]')
    badge = filtered_page.select_one('.tp-device-table .badge')
    assert badge
    assert badge.get_text(strip=True) == 'Agent'


def test_new_device_reveal(admin_client: Client, domain_instance: dict[str, Any]) -> None:
    """Reveal a device beyond the preview without widening an unrelated parent's query."""
    domain = domain_instance['domain']
    SecurityConfig.objects.create(permitted_no_onboarding_pki_protocols=[NoOnboardingPkiProtocol.MANUAL.value])
    DeviceModel.objects.bulk_create([DeviceModel(common_name=f'aaa-{i}', domain=domain) for i in range(26)])
    url = reverse('home:create_device', args=[domain.pk, 'manual'])
    response = admin_client.post(
        url,
        {
            'domain': '9999999',
            'common_name': 'zzz-pump',
            'no_onboarding_pki_protocols': [NoOnboardingPkiProtocol.MANUAL.value],
        },
        headers=PANEL,
    )
    assert response.status_code == HTTPStatus.CREATED
    device = DeviceModel.objects.get(pk=response.json()['created'])
    assert device.domain_id == domain.pk
    scope = reverse('home:domain', args=[domain.pk])
    background = admin_client.get(scope, headers={'X-Topology-Read': '1'})
    assert b'Added device zzz-pump' not in background.content
    assert b'data-refresh' in background.content
    filtered = admin_client.get(scope, {'focus': device.pk, 'q': 'aaa', 'via': 'issuer', 'sort': 'name'})
    assert b'Added device zzz-pump' in filtered.content
    assert filtered.context['excluded']
    page = BeautifulSoup(filtered.content, 'html.parser')
    link = page.select_one('[data-result] a[href*="show=all"]')['href']
    expanded = admin_client.get(scope + link)
    assert len(expanded.context['device_rows']) == 27
    assert not expanded.context.get('outside_preview')
    assert expanded.context['via'] == 'issuer'
    assert b'Open device' in expanded.content
    assert reverse('home:device', args=[device.pk]).encode() in expanded.content
    preview = admin_client.get(scope, {'focus': device.pk, 'sort': 'name'})
    assert not preview.context['excluded']
    assert b'Reveal in this list' in preview.content
    detached = DeviceModel.objects.create(common_name='other')
    assert 'focus_record' not in admin_client.get(scope, {'focus': detached.pk}).context


@pytest.mark.parametrize('permission', ['manage_devices', 'manage_domains'])
def test_parent_and_create_permissions(
    client: Client, django_user_model: Any, domain_instance: dict[str, Any], permission: str
) -> None:
    """Neither parent permission nor creation permission alone is sufficient."""
    sign_in(client, django_user_model, permission)
    for url in (
        reverse('home:create_device', args=[domain_instance['domain'].pk, 'manual']),
        reverse('home:create_domain', args=[domain_instance['issuing_ca'].pk]),
    ):
        assert client.get(url).status_code == HTTPStatus.FORBIDDEN
        assert client.post(url, {}).status_code == HTTPStatus.FORBIDDEN
