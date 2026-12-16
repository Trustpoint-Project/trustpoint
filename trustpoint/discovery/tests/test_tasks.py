# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Shared scan reservations, cancellation, and background inventory writes."""

from datetime import timedelta
from unittest.mock import patch, sentinel

import pytest
from django.utils import timezone
from django_q.exceptions import TimeoutException
from django_q.models import OrmQ

from discovery.models import DiscoveredDevice, DiscoveryPort, DiscoveryScan
from discovery.services import SCAN_RUN_TIMEOUT_SECONDS, ScanManager
from discovery.tasks import run_scan
from pki.models import CertificateModel

pytestmark = pytest.mark.django_db


@pytest.fixture
def queued_scan():
    with patch('discovery.services.async_task'):
        assert ScanManager.begin_scan('192.168.1.1', '192.168.1.100')
    return DiscoveryScan.objects.get(pk=1)


def test_scan_reservation_enqueues_only_once():
    assert ScanManager.begin_scan('192.168.1.1', '192.168.1.100')
    assert not ScanManager.begin_scan('192.168.2.1', '192.168.2.100')
    state = DiscoveryScan.objects.get(pk=1)
    task = OrmQ.objects.get().task
    assert task['func'] == 'discovery.tasks.run_scan'
    assert task['args'] == (str(state.scan_id),)
    assert task['timeout'] == SCAN_RUN_TIMEOUT_SECONDS
    assert task['ack_failure']
    assert ScanManager.get_state() == {
        'scan_running': True,
        'stop_pending': False,
        'start_ip': '192.168.1.1',
        'end_ip': '192.168.1.100',
        'outcome': '',
        'failed_hosts': 0,
    }


def test_enqueue_failure_rolls_back_reservation():
    with patch('discovery.services.async_task', side_effect=RuntimeError('Queue unavailable')):
        with pytest.raises(RuntimeError, match='Queue unavailable'):
            ScanManager.begin_scan('192.168.1.1', '192.168.1.100')
    assert not DiscoveryScan.objects.filter(is_running=True).exists()


def test_queued_scan_survives_worker_backlog():
    """Waiting in the queue does not consume any execution time."""
    claim_age = timedelta(minutes=30)
    DiscoveryScan.objects.create(
        pk=1,
        is_running=True,
        claimed_at=timezone.now() - claim_age,
        started_at=None,
    )

    assert ScanManager.get_state()['scan_running'] is True


def test_cancel_queued_scan_does_not_cancel_newer_scan(queued_scan):
    ScanManager.request_stop()
    assert not ScanManager.get_state()['scan_running']
    with patch('discovery.services.async_task'):
        assert ScanManager.begin_scan('192.168.2.1', '192.168.2.10')
    with patch('discovery.tasks.OTScanner') as scanner:
        run_scan(str(queued_scan.scan_id))
    scanner.assert_not_called()
    assert ScanManager.get_state()['scan_running']
    assert ScanManager.get_state()['start_ip'] == '192.168.2.1'


def test_scan_task_persists_inventory_and_cannot_run_twice(queued_scan):
    DiscoveryPort.objects.create(port_number=443, description='HTTPS')

    def scan(start, end, *, should_stop):
        assert (start, end) == ('192.168.1.1', '192.168.1.100')
        assert not should_stop()
        run_scan(str(queued_scan.scan_id))
        return [{'ip': '192.168.1.50', 'hostname': 'plc', 'ports': [443], 'ssl_info': {'ssl_open': True}}]

    with patch('discovery.tasks.OTScanner') as scanner:
        scanner.return_value.failed_hosts = 0
        scanner.return_value.iter_scan_results.side_effect = scan
        run_scan(str(queued_scan.scan_id))
        run_scan(str(queued_scan.scan_id))
    scanner.assert_called_once_with(target_ports=[443])
    device = DiscoveredDevice.objects.get(ip_address='192.168.1.50')
    assert device.hostname == 'plc'
    assert device.open_ports == [443]
    assert device.ssl_info == {'ssl_open': True}
    assert not ScanManager.get_state()['scan_running']


def test_running_scan_observes_shared_cancellation_and_skips_results(queued_scan):
    def scan(_start, _end, *, should_stop):
        ScanManager.request_stop()
        assert ScanManager.get_state()['stop_pending']
        assert should_stop()
        return [{'ip': '192.168.1.50', 'ports': [443], 'ssl_info': {}}]

    with patch('discovery.tasks.OTScanner') as scanner:
        scanner.return_value.failed_hosts = 0
        scanner.return_value.iter_scan_results.side_effect = scan
        run_scan(str(queued_scan.scan_id))
    assert not DiscoveredDevice.objects.exists()
    assert not ScanManager.get_state()['scan_running']
    assert not ScanManager.get_state()['stop_pending']


def test_certificate_object_is_saved_and_removed_from_json(queued_scan):
    result = {
        'ip': '192.168.1.60',
        'ports': [443],
        'ssl_info': {'ssl_open': True, 'cert_object': sentinel.cert},
    }
    saved_certificate = CertificateModel()
    with (
        patch('discovery.tasks.OTScanner') as scanner,
        patch('discovery.tasks.CertificateModel.save_certificate', return_value=saved_certificate) as save,
        patch('discovery.tasks._flush_batch') as flush,
    ):
        scanner.return_value.failed_hosts = 0
        scanner.return_value.iter_scan_results.return_value = [result]
        run_scan(str(queued_scan.scan_id))
    save.assert_called_once_with(sentinel.cert)
    written = flush.call_args.args[0][0]
    assert written.certificate_record is saved_certificate
    assert written.ssl_info == {'ssl_open': True}


def test_certificate_save_failure_does_not_lose_discovered_device(queued_scan):
    def fail(_certificate):
        DiscoveryPort.objects.create(port_number=443, description='duplicate')

    DiscoveryPort.objects.create(port_number=443, description='HTTPS')
    with (
        patch('discovery.tasks.OTScanner') as scanner,
        patch('discovery.tasks.CertificateModel.save_certificate', side_effect=fail),
    ):
        scanner.return_value.failed_hosts = 0
        scanner.return_value.iter_scan_results.return_value = [
            {
                'ip': '192.168.1.60',
                'ports': [443],
                'ssl_info': {'ssl_open': True, 'cert_object': sentinel.cert},
            }
        ]
        run_scan(str(queued_scan.scan_id))
    device = DiscoveredDevice.objects.get(ip_address='192.168.1.60')
    assert device.certificate_record is None
    assert device.ssl_info == {'ssl_open': True}
    assert not ScanManager.get_state()['scan_running']


def test_timeout_keeps_completed_scan_results(queued_scan):
    """The first completed observation is durable even if later probes time out."""

    def scan(_start, _end, *, should_stop):
        assert not should_stop()
        yield {'ip': '192.168.1.50', 'ports': [443], 'ssl_info': {}}
        raise TimeoutException('Task timed out')

    with patch('discovery.tasks.OTScanner') as scanner:
        scanner.return_value.iter_scan_results.side_effect = scan
        with pytest.raises(TimeoutException):
            run_scan(str(queued_scan.scan_id))

    assert DiscoveredDevice.objects.filter(ip_address='192.168.1.50', open_ports=[443]).exists()
    assert ScanManager.get_state()['outcome'] == 'Failed'


@pytest.mark.parametrize('error', [RuntimeError('Scanner failed'), TimeoutException('Task timed out')])
def test_task_failure_releases_scan_state(queued_scan, error):
    with patch('discovery.tasks.OTScanner') as scanner:
        scanner.return_value.failed_hosts = 0
        scanner.return_value.iter_scan_results.side_effect = error
        with pytest.raises(type(error)):
            run_scan(str(queued_scan.scan_id))
    assert not ScanManager.get_state()['scan_running']


def test_dead_worker_state_expires_and_stale_job_cannot_release_new_scan(queued_scan):
    DiscoveryScan.objects.filter(pk=1).update(
        started_at=timezone.now() - timedelta(seconds=SCAN_RUN_TIMEOUT_SECONDS + 11),
    )
    assert not ScanManager.get_state()['scan_running']
    with patch('discovery.services.async_task'):
        assert ScanManager.begin_scan('192.168.2.1', '192.168.2.10')
    run_scan(str(queued_scan.scan_id))
    assert ScanManager.get_state()['scan_running']


def test_stop_when_idle_does_not_leave_stopping_status():
    ScanManager.request_stop()
    assert not ScanManager.get_state()['stop_pending']


def test_rescan_preserves_values_a_failed_probe_did_not_observe():
    """A temporary DNS or TLS failure must not erase learned inventory data."""
    from discovery.tasks import _flush_batch
    from pki.util.x509 import CertificateGenerator

    root, _key = CertificateGenerator.create_root_ca('Discovery Root')
    certificate = CertificateModel.save_certificate(root)
    DiscoveredDevice.objects.create(
        ip_address='10.0.0.5',
        hostname='plc-5',
        open_ports=[443],
        ssl_info={'ssl_open': True},
        certificate_record=certificate,
    )

    _flush_batch(
        [
            DiscoveredDevice(
                ip_address='10.0.0.5',
                hostname='',
                open_ports=[],
                ssl_info={},
                certificate_record=None,
            )
        ]
    )

    device = DiscoveredDevice.objects.get(ip_address='10.0.0.5')
    assert device.hostname == 'plc-5'
    assert device.ssl_info == {'ssl_open': True}
    assert device.certificate_record_id == certificate.pk
    assert device.open_ports == [443]
