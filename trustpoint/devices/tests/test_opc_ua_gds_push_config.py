# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Persistence and API coverage for dedicated GDS Push settings."""

from unittest.mock import patch

import pytest
from django.core.exceptions import ValidationError
from django.db import connection

from devices.models import DeviceModel, OpcUaGdsPushConfig
from devices.serializers import DeviceSerializer
from onboarding.models import OnboardingPkiProtocol, OnboardingProtocol


@pytest.fixture
def opc_device(device_instance_onboarding):
    device = device_instance_onboarding['device']
    device.device_type = DeviceModel.DeviceType.OPC_UA_GDS_PUSH
    device.ip_address = '127.0.0.1'
    device.onboarding_config.onboarding_protocol = OnboardingProtocol.OPC_GDS_PUSH
    device.onboarding_config.set_pki_protocols([OnboardingPkiProtocol.OPC_GDS_PUSH])
    device.onboarding_config.save()
    device.save()
    return device


def test_config_only_created_for_gds_devices(opc_device):
    generic = DeviceModel.objects.create(common_name='generic-config-test')
    assert not OpcUaGdsPushConfig.objects.filter(device=generic).exists()
    assert OpcUaGdsPushConfig.objects.filter(device=opc_device).count() == 1
    opc_device.save()
    assert OpcUaGdsPushConfig.objects.filter(device=opc_device).count() == 1
    device_id = opc_device.pk
    opc_device.delete()
    assert not OpcUaGdsPushConfig.objects.filter(device_id=device_id).exists()


def test_password_is_encrypted_and_not_returned_by_api(opc_device):
    config = opc_device.opc_ua_gds_push_config
    config.opc_password = 'optional-secret'
    config.save(update_fields=['opc_password'])
    config.refresh_from_db()
    assert config.opc_password == 'optional-secret'
    with connection.cursor() as cursor:
        cursor.execute('SELECT opc_password FROM devices_opcuagdspushconfig WHERE id = %s', [config.pk])
        stored = cursor.fetchone()[0]
    assert stored and stored != 'optional-secret'
    result = DeviceSerializer(opc_device).data
    assert 'opc_password' not in result['opc_ua_gds_push_config']
    assert 'opc_password' not in result['onboarding_config']


@pytest.mark.parametrize('legacy', [False, True])
@pytest.mark.usefixtures('permissive_protocol_policy')
def test_api_accepts_nested_and_legacy_locations(opc_device, legacy):
    values = {'opc_user': 'admin', 'opc_password': 'secret', 'opc_server_port': 4841}
    if legacy:
        payload = {'opc_server_port': values.pop('opc_server_port'), 'onboarding_config': values}
    else:
        payload = {'opc_ua_gds_push_config': values}
    serializer = DeviceSerializer(opc_device, data=payload, partial=True)
    assert serializer.is_valid(), serializer.errors
    serializer.save()
    config = OpcUaGdsPushConfig.objects.get(device=opc_device)
    assert config.opc_server_port == 4841
    assert config.opc_user == 'admin'
    assert config.opc_password == 'secret'
    assert serializer.data['opc_ua_gds_push_config']['opc_user'] == 'admin'
    assert serializer.data['opc_ua_gds_push_config']['opc_server_port'] == 4841


@pytest.mark.usefixtures('permissive_protocol_policy')
def test_derived_inventory_state_is_not_writable_through_api(opc_device):
    """Observed inventory and discovery results must not be forgeable through the device API."""
    config = opc_device.opc_ua_gds_push_config
    observed = {'certificate_groups': [{'name': 'server'}]}
    discovered = [{'name': 'discovered'}]
    config.opc_gds_push_certificate_inventory = observed
    config.opc_gds_push_certificate_groups = discovered
    config.save(update_fields=['opc_gds_push_certificate_inventory', 'opc_gds_push_certificate_groups'])

    serializer = DeviceSerializer(
        opc_device,
        data={
            'opc_ua_gds_push_config': {
                'opc_gds_push_certificate_inventory': {'certificate_groups': []},
                'opc_gds_push_certificate_groups': [{'name': 'forged'}],
                'opc_gds_push_certificate_inventory_updated_at': '2020-01-01T00:00:00Z',
            }
        },
        partial=True,
    )
    assert serializer.is_valid(), serializer.errors
    serializer.save()

    config.refresh_from_db()
    assert config.opc_gds_push_certificate_inventory == observed
    assert config.opc_gds_push_certificate_groups == discovered
    assert config.opc_gds_push_certificate_inventory_updated_at is None


def test_password_requires_user(opc_device):
    """A password without a user would be silently ignored, so reject it."""
    config = opc_device.opc_ua_gds_push_config
    config.opc_password = 'secret'
    with pytest.raises(ValidationError):
        config.full_clean()
    config.opc_user = 'admin'
    config.full_clean()


def test_trustlist_limits_default_to_disabled(opc_device):
    config = opc_device.opc_ua_gds_push_config
    assert config.opc_gds_push_max_trustlist_entries == 0
    assert config.opc_gds_push_max_trustlist_element_size == 0
    assert config.opc_gds_push_require_crls is True
    assert config.opc_gds_push_renewal_threshold_days == 30
    assert config.opc_gds_push_server_validation == 'pinned'
    assert config.opc_gds_push_trustlist_mode == 'managed'
    assert config.opc_gds_push_managed_trustlist_state == {}
    assert config.opc_gds_push_additional_trust_store is None
    assert config.opc_gds_push_certificate_inventory == {}
    assert config.opc_gds_push_certificate_inventory_updated_at is None
    config.opc_gds_push_max_trustlist_entries = 62
    config.opc_gds_push_max_trustlist_element_size = 4096
    config.save(update_fields=['opc_gds_push_max_trustlist_entries', 'opc_gds_push_max_trustlist_element_size'])
    config.opc_gds_push_require_crls = False
    config.save(update_fields=['opc_gds_push_require_crls'])
    config.refresh_from_db()
    assert config.opc_gds_push_max_trustlist_entries == 62
    assert config.opc_gds_push_max_trustlist_element_size == 4096
    assert config.opc_gds_push_require_crls is False


def test_server_url_defaults_empty_and_persists(opc_device):
    config = opc_device.opc_ua_gds_push_config
    assert config.opc_server_url == ''
    config.opc_server_url = 'opc.tcp://public.example:4840/plant'
    config.full_clean()
    config.save(update_fields=['opc_server_url'])
    config.refresh_from_db()
    assert config.opc_server_url == 'opc.tcp://public.example:4840/plant'


def test_url_only_device_does_not_require_ip(opc_device):
    config = opc_device.opc_ua_gds_push_config
    config.opc_server_url = 'opc.tcp://public.example:4840/plant'
    config.save(update_fields=['opc_server_url'])
    opc_device.ip_address = None
    opc_device.save(update_fields=['ip_address'])

    opc_device.full_clean()


def test_device_without_url_or_ip_is_rejected(opc_device):
    config = opc_device.opc_ua_gds_push_config
    config.opc_server_url = ''
    config.save(update_fields=['opc_server_url'])
    opc_device.ip_address = None

    with pytest.raises(ValidationError, match='IP address or OPC Server URL'):
        opc_device.full_clean()


def test_invalid_server_url_is_rejected(opc_device):
    config = opc_device.opc_ua_gds_push_config
    config.opc_server_url = 'opc.tcp://'

    with pytest.raises(ValidationError, match='must include a host'):
        config.full_clean()


def test_server_key_rollover_defaults_to_reuse(opc_device):
    config = opc_device.opc_ua_gds_push_config
    assert config.opc_gds_push_regenerate_server_key is False
    config.opc_gds_push_regenerate_server_key = True
    config.save(update_fields=['opc_gds_push_regenerate_server_key'])
    config.refresh_from_db()
    assert config.opc_gds_push_regenerate_server_key is True


def test_config_change_preserves_workflow_device_event(opc_device):
    with patch('workflows2.integrations.devices.Workflow2Handler.handle') as handle:
        config = opc_device.opc_ua_gds_push_config
        config.opc_server_port = 4841
        config.save(update_fields=['opc_server_port'])
    context = handle.call_args.args[0]
    assert context.device.pk == opc_device.pk
    assert context.operation == 'updated'
    assert context.event_payload['device']['changes']['opc_server_port'] == {'before': 4840, 'after': 4841}


@pytest.mark.usefixtures('permissive_protocol_policy')
def test_api_creates_url_only_device_without_ip(device_instance_onboarding):
    domain = device_instance_onboarding['device'].domain
    payload = {
        'common_name': 'created-url-only-opc-config',
        'device_type': 2,
        'domain': domain.pk,
        'onboarding_config': {'onboarding_protocol': 7, 'pki_protocols': ['OPC_GDS_PUSH']},
        'opc_ua_gds_push_config': {
            'opc_server_url': 'opc.tcp://public.example:4840/plant',
            'opc_user': 'admin',
        },
    }
    serializer = DeviceSerializer(data=payload)
    assert serializer.is_valid(), serializer.errors
    device = serializer.save()
    assert device.ip_address is None
    assert device.opc_ua_gds_push_config.opc_server_url == 'opc.tcp://public.example:4840/plant'


@pytest.mark.parametrize('legacy', [False, True])
@pytest.mark.usefixtures('permissive_protocol_policy')
def test_api_creates_device_with_dedicated_config(device_instance_onboarding, legacy):
    domain = device_instance_onboarding['device'].domain
    payload = {
        'common_name': 'created-opc-config',
        'device_type': 2,
        'domain': domain.pk,
        'ip_address': '127.0.0.1',
        'onboarding_config': {'onboarding_protocol': 7, 'pki_protocols': ['OPC_GDS_PUSH']},
    }
    if legacy:
        payload['opc_server_port'] = 4842
        payload['onboarding_config'].update({'opc_user': 'admin', 'opc_password': 'secret'})
    else:
        payload['opc_ua_gds_push_config'] = {
            'opc_server_port': 4842,
            'opc_user': 'admin',
            'opc_password': 'secret',
        }
    serializer = DeviceSerializer(data=payload)
    assert serializer.is_valid(), serializer.errors
    device = serializer.save()
    assert device.opc_ua_gds_push_config.opc_server_port == 4842
    assert device.opc_ua_gds_push_config.opc_user == 'admin'
    assert device.opc_ua_gds_push_config.opc_password == 'secret'
    assert serializer.data['opc_ua_gds_push_config']['opc_user'] == 'admin'
    assert 'opc_password' not in serializer.data['opc_ua_gds_push_config']
