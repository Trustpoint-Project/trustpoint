# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Permission and scheduling regressions for GDS Push."""

from datetime import timedelta
from io import StringIO
from unittest.mock import AsyncMock, Mock, patch

import pytest
from django.contrib.auth.models import Permission
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone
from django_q.models import Schedule

from devices.models import DeviceModel, GdsPushCertificateMapping, OpcUaGdsPushConfig
from devices.tasks import perform_gds_push_update
from management.models import NotificationConfig, NotificationModel, NotificationStatus
from pki.tests.credential_helpers import issue_test_credential


@pytest.mark.parametrize(
    ('action', 'permission', 'task'),
    [
        ('devices_update_trustlist', 'manage_devices', 'devices.tasks.update_gds_push_trustlist'),
        (
            'devices_update_server_certificate',
            'issue_certificates',
            'devices.tasks.update_gds_push_server_certificate',
        ),
        (
            'devices_refresh_inventory',
            'manage_devices',
            'devices.tasks.refresh_gds_push_certificate_inventory',
        ),
    ],
)
def test_gds_action_requires_permission(client, django_user_model, gds_device, action, permission, task):
    user = django_user_model.objects.create_user(username='gds-reader', password='test-password')
    user.role.permissions.clear()
    client.force_login(user)
    url = reverse(f'devices:{action}', kwargs={'pk': gds_device.pk})
    with patch('devices.views.gds_push.async_task') as enqueue:
        assert client.post(url).status_code == 403
        enqueue.assert_not_called()
        user.role.permissions.add(Permission.objects.get(codename=permission))
        # The dedicated push permission is required in addition to the view permission.
        assert client.post(url).status_code == 403
        user.role.permissions.add(Permission.objects.get(codename='manage_gds_push'))
        assert client.post(url).status_code == 302
        enqueue.assert_called_once_with(task, gds_device.pk, user.pk, timeout=900)


@pytest.mark.parametrize(
    ('action', 'permission', 'task_name'),
    [
        ('devices_update_trustlist', 'manage_devices', 'update_gds_push_trustlist'),
        ('devices_update_server_certificate', 'issue_certificates', 'update_gds_push_server_certificate'),
        ('devices_refresh_inventory', 'manage_devices', 'refresh_gds_push_certificate_inventory'),
    ],
)
def test_gds_run_now_executes_immediately(client, django_user_model, gds_device, action, permission, task_name):
    """Run Now executes the operation in the request instead of queuing it."""
    user = django_user_model.objects.create_user(username='gds-run-now', password='test-password')
    user.role.permissions.set(Permission.objects.filter(codename__in=[permission, 'manage_gds_push']))
    client.force_login(user)
    url = reverse(f'devices:{action}', kwargs={'pk': gds_device.pk})

    with (
        patch('devices.views.gds_push.async_task') as enqueue,
        patch(f'devices.tasks.{task_name}', return_value=(True, 'updated')) as run_now,
    ):
        response = client.post(url, {'run_now': '1'})

    assert response.status_code == 302
    enqueue.assert_not_called()
    run_now.assert_called_once_with(gds_device.pk, user.pk)


@pytest.fixture
def gds_device(mock_models):
    device = mock_models['device']
    device.device_type = DeviceModel.DeviceType.OPC_UA_GDS_PUSH
    device.save(update_fields=['device_type'])
    return device


def test_application_credential_mappings_page_renders(admin_client, gds_device):
    """The mappings page must render from the shared Trustpoint base template."""
    url = reverse('devices:devices_gds_push_certificate_mappings', kwargs={'pk': gds_device.pk})

    response = admin_client.get(url)

    assert response.status_code == 200
    assert 'devices/gds_push_certificate_mappings.html' in [t.name for t in response.templates]


def test_mappings_page_shows_discovered_groups_and_management_slot(admin_client, gds_device):
    """Show discovered groups separately from optional Application Credential mappings."""
    config = gds_device.opc_ua_gds_push_config
    config.opc_gds_push_certificate_groups = [
        {
            'node_id': 'ns=0;i=14156',
            'name': 'DefaultApplicationGroup',
            'purpose': '',
            'is_application': True,
            'managed_type_id': 'ns=0;i=12560',
            'certificate_types': [
                {
                    'id': 'ns=0;i=12560',
                    'identifier': 12560,
                    'name': 'RsaSha256ApplicationCertificateType',
                    'default_profile': 'opc_ua',
                },
                {
                    'id': 'ns=0;i=12557',
                    'identifier': 12557,
                    'name': 'ApplicationCertificateType',
                    'default_profile': None,
                },
            ],
        },
        {
            'node_id': 'ns=0;i=14157',
            'name': 'DefaultHttpsGroup',
            'purpose': '',
            'is_application': False,
            'managed_type_id': 'ns=0;i=12558',
            'certificate_types': [
                {
                    'id': 'ns=0;i=12558',
                    'identifier': 12558,
                    'name': 'HttpsCertificateType',
                    'default_profile': None,
                },
            ],
        },
    ]
    config.save(update_fields=['opc_gds_push_certificate_groups'])

    for mapping_args in (
        {
            'certificate_group_id': 'ns=0;i=14156',
            'certificate_group_name': 'DefaultApplicationGroup',
            'certificate_type_id': 'ns=0;i=12557',
            'certificate_type_name': 'ApplicationCertificateType',
        },
        {
            'certificate_group_id': 'ns=0;i=14157',
            'certificate_group_name': 'DefaultHttpsGroup',
            'certificate_type_id': 'ns=0;i=12558',
            'certificate_type_name': 'HttpsCertificateType',
            'enabled': False,
        },
    ):
        common_name = f'mapped-{mapping_args["certificate_type_id"]}'
        credential = issue_test_credential(gds_device, 'opc_ua', common_name=common_name)
        GdsPushCertificateMapping.objects.create(device=gds_device, issued_credential=credential, **mapping_args)

    url = reverse('devices:devices_gds_push_certificate_mappings', kwargs={'pk': gds_device.pk})

    response = admin_client.get(url)

    assert response.status_code == 200
    rows_by_type = {row['type_name']: row for row in response.context['discovered_group_rows']}
    assert rows_by_type['RsaSha256ApplicationCertificateType']['is_managed'] is True
    assert rows_by_type['ApplicationCertificateType']['is_mapped'] is True
    assert rows_by_type['HttpsCertificateType']['is_managed'] is False
    assert rows_by_type['HttpsCertificateType']['is_mapping_disabled'] is True
    assert b'DefaultApplicationGroup' in response.content
    assert b'RsaSha256ApplicationCertificateType' in response.content
    assert b'Server management' in response.content
    assert b'Mapped (disabled)' in response.content


def test_discover_certificate_groups_runs_immediately(client, django_user_model, gds_device):
    """Discovering certificate groups is a foreground action on the mappings page."""
    user = django_user_model.objects.create_user(username='gds-discover', password='test-password')
    user.role.permissions.set(Permission.objects.filter(codename__in=['manage_devices', 'manage_gds_push']))
    client.force_login(user)
    url = reverse('devices:devices_gds_push_certificate_mappings', kwargs={'pk': gds_device.pk})

    with (
        patch('devices.views.gds_push.async_task') as enqueue,
        patch('devices.tasks.refresh_gds_push_certificate_groups', return_value=(True, 'discovered')) as discover,
    ):
        response = client.post(url, {'action': 'discover_groups'})

    assert response.status_code == 302
    enqueue.assert_not_called()
    discover.assert_called_once_with(gds_device.pk, user.pk)


def test_switching_to_authoritative_requires_preview(client, django_user_model, gds_device):
    """Authoritative mode is entered through the preview flow, not the settings form."""
    user = django_user_model.objects.create_user(username='gds-mode', password='test-password')
    user.role.permissions.set(Permission.objects.filter(codename__in=['manage_devices', 'manage_gds_push']))
    client.force_login(user)
    url = reverse('devices:devices_trustlist_mode', kwargs={'pk': gds_device.pk})

    response = client.post(url, {'mode': 'authoritative'})

    assert response.status_code == 302
    assert reverse('devices:devices_trustlist_authoritative_preview', kwargs={'pk': gds_device.pk}) in response.url
    gds_device.opc_ua_gds_push_config.refresh_from_db()
    assert gds_device.opc_ua_gds_push_config.opc_gds_push_trustlist_mode == 'managed'


def test_authoritative_preview_lists_removals_and_confirms(admin_client, gds_device):
    """Preview removals and persist authoritative mode only after confirmation."""
    preview = (
        True,
        '1 trust-list entry would be removed',
        {'Server': {'TrustedCertificates': [{'sha256': 'abc123', 'subject': 'CN=external'}]}},
    )
    service = Mock()
    service.preview_authoritative_trustlist = AsyncMock(return_value=preview)
    url = reverse('devices:devices_trustlist_authoritative_preview', kwargs={'pk': gds_device.pk})

    with patch('request.gds_push.GdsPushService', return_value=service):
        response = admin_client.get(url)

    assert response.status_code == 200
    assert b'CN=external' in response.content

    response = admin_client.post(url, {'confirm': 'yes'})
    assert response.status_code == 302
    gds_device.opc_ua_gds_push_config.refresh_from_db()
    assert gds_device.opc_ua_gds_push_config.opc_gds_push_trustlist_mode == 'authoritative'


def test_server_settings_save_without_schedule_change_keeps_next_run(admin_client, gds_device):
    """Saving only non-scheduling settings must not postpone the next renewal."""
    config = gds_device.opc_ua_gds_push_config
    config.opc_gds_push_enable_periodic_update = True
    config.opc_gds_push_renewal_interval = 12
    config.save(update_fields=['opc_gds_push_enable_periodic_update', 'opc_gds_push_renewal_interval'])
    task_name = f'gds_push_update_{gds_device.pk}'
    first = Schedule.objects.get(name=task_name)

    response = admin_client.post(
        reverse('devices:devices_cert_renewal_settings', kwargs={'pk': gds_device.pk}),
        {
            'opc_gds_push_enable_periodic_update': 'on',
            'opc_gds_push_renewal_interval': '12',
            'opc_gds_push_max_trustlist_entries': '10',
            'opc_gds_push_max_trustlist_element_size': '1024',
            'opc_gds_push_renewal_threshold_days': '30',
            'opc_gds_push_server_validation': 'pinned',
        },
    )

    assert response.status_code == 302
    config.refresh_from_db()
    assert config.opc_gds_push_max_trustlist_entries == 10
    assert Schedule.objects.get(name=task_name).pk == first.pk


def test_server_certificate_update_requires_confirmation(admin_client, gds_device):
    """The certificate replacement is only queued from the confirmation page."""
    url = reverse('devices:devices_update_server_certificate_confirm', kwargs={'pk': gds_device.pk})

    response = admin_client.get(url)

    assert response.status_code == 200
    assert b'The active server certificate will be replaced' in response.content
    assert b'Queue Update' in response.content
    assert b'Run Now' in response.content


def test_saving_settings_replaces_legacy_schedules_and_disable_cancels(gds_device):
    config = gds_device.opc_ua_gds_push_config
    task_name = f'gds_push_update_{gds_device.pk}'
    Schedule.objects.create(name=f'{task_name}_12345', func='devices.tasks.perform_gds_push_update')
    config.opc_gds_push_enable_periodic_update = True
    config.save(update_fields=['opc_gds_push_enable_periodic_update'])
    first = Schedule.objects.get(name=task_name)
    config.opc_gds_push_renewal_interval = 24
    config.save(update_fields=['opc_gds_push_renewal_interval'])
    replacement = Schedule.objects.get(name=task_name)
    assert replacement.pk != first.pk
    assert Schedule.objects.filter(name__startswith=task_name).count() == 1
    assert timezone.now() + timedelta(hours=23) < replacement.next_run < timezone.now() + timedelta(hours=25)
    config.opc_gds_push_enable_periodic_update = False
    config.save(update_fields=['opc_gds_push_enable_periodic_update'])
    assert not Schedule.objects.filter(name__startswith=task_name).exists()
    config.refresh_from_db()
    assert config.opc_gds_push_last_update_scheduled_at is None


def test_obsolete_jobs_skip_and_a_due_job_reserves_one_successor(gds_device):
    config = gds_device.opc_ua_gds_push_config
    config.opc_gds_push_enable_periodic_update = True
    config.save(update_fields=['opc_gds_push_enable_periodic_update'])
    service = Mock(
        reconcile=AsyncMock(return_value=(True, 'updated', b'certificate')),
    )
    with patch('devices.tasks.GdsPushService', return_value=service) as constructor:
        perform_gds_push_update(gds_device.pk)
        constructor.assert_not_called()
        type(config).objects.filter(pk=config.pk).update(
            opc_gds_push_last_update_scheduled_at=timezone.now() - timedelta(seconds=1),
        )
        perform_gds_push_update(gds_device.pk)
        perform_gds_push_update(gds_device.pk)
    service.reconcile.assert_awaited_once()
    assert Schedule.objects.filter(name=f'gds_push_update_{gds_device.pk}').count() == 1


def test_invalid_mapping_id_does_not_500(admin_client, gds_device):
    """A malformed mapping id is a form error, not an unhandled ValueError."""
    url = reverse('devices:devices_gds_push_certificate_mappings', kwargs={'pk': gds_device.pk})

    response = admin_client.post(url, {'action': 'delete_mapping', 'mapping_id': 'abc'})

    assert response.status_code == 302


def test_delete_page_removes_device(admin_client, gds_device):
    """PostgreSQL must accept the row lock although the domain join is an outer join."""
    response = admin_client.post(reverse('devices:devices_device_delete'), {'pks': str(gds_device.pk)})

    assert response.status_code == 302
    assert not DeviceModel.objects.filter(pk=gds_device.pk).exists()


def test_gds_failure_notification_reopens_after_recovery(gds_device):
    """A recovered device resolves the alert; a new failure reopens it."""
    config = gds_device.opc_ua_gds_push_config
    config.opc_gds_push_enable_periodic_update = True
    config.save(update_fields=['opc_gds_push_enable_periodic_update'])
    NotificationConfig.objects.update_or_create(pk=1, defaults={'enabled': True})
    event = f'GDS_PUSH_FAILED_{gds_device.pk}'
    overdue = timezone.now() - timedelta(hours=1)
    OpcUaGdsPushConfig.objects.filter(pk=config.pk).update(opc_gds_push_last_update_scheduled_at=overdue)

    call_command('check_gds_push_failures', stdout=StringIO())
    notification = NotificationModel.objects.get(event=event)
    assert notification.device_id == gds_device.pk
    assert notification.statuses.filter(status='NEW').exists()
    assert NotificationModel.objects.filter(event=event).count() == 1

    OpcUaGdsPushConfig.objects.filter(pk=config.pk).update(
        opc_gds_push_last_update_scheduled_at=timezone.now() + timedelta(hours=1)
    )
    call_command('check_gds_push_failures', stdout=StringIO())
    notification.refresh_from_db()
    assert notification.statuses.filter(status=NotificationStatus.StatusChoices.SOLVED).exists()

    OpcUaGdsPushConfig.objects.filter(pk=config.pk).update(opc_gds_push_last_update_scheduled_at=overdue)
    call_command('check_gds_push_failures', stdout=StringIO())
    notification.refresh_from_db()
    assert notification.statuses.filter(status='NEW').exists()


def test_failed_update_remains_retryable(gds_device):
    config = gds_device.opc_ua_gds_push_config
    config.opc_gds_push_enable_periodic_update = True
    config.save()
    service = Mock(
        reconcile=AsyncMock(side_effect=RuntimeError('temporary failure')),
    )
    with patch('devices.tasks.GdsPushService', return_value=service):
        with pytest.raises(RuntimeError, match='temporary failure'):
            perform_gds_push_update(gds_device.pk)
        config.refresh_from_db()
        assert config.opc_gds_push_last_update_scheduled_at is None
        service.reconcile.side_effect = None
        service.reconcile.return_value = (True, 'updated', b'certificate')
        perform_gds_push_update(gds_device.pk)
    assert service.reconcile.await_count == 2
    assert Schedule.objects.filter(name=f'gds_push_update_{gds_device.pk}').count() == 1
