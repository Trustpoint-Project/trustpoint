# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Background network discovery and inventory updates."""

from ipaddress import IPv4Address
from time import monotonic
from typing import Any

from django.db import transaction
from django.utils import timezone

from discovery.models import DiscoveredDevice, DiscoveryPort, DiscoveryScan
from discovery.scanner import OTScanner
from discovery.services import validate_scan_size
from pki.models.certificate import CertificateModel

_WRITE_BATCH_SIZE = 200


def _flush_batch(batch: list[DiscoveredDevice], closed_ports: dict[str, set[int]] | None = None) -> None:
    """Write observed data while preserving endpoints with inconclusive probes."""
    previous_rows = {
        row.ip_address: row
        for row in DiscoveredDevice.objects.filter(ip_address__in=[device.ip_address for device in batch])
    }
    observed_devices = []
    for device in batch:
        previous = previous_rows.get(device.ip_address)
        if previous is None:
            if device.open_ports:
                observed_devices.append(device)
            continue
        observed_devices.append(device)
        closed = (closed_ports or {}).get(device.ip_address, set())
        if not device.hostname:
            device.hostname = previous.hostname
        device.open_ports = sorted((set(previous.open_ports) | set(device.open_ports)) - closed)
        previous_tls = previous.ssl_info or {}
        current_tls = device.ssl_info or {}
        previous_endpoints = previous_tls.get('endpoints', {})
        current_endpoints = current_tls.get('endpoints', {})
        endpoints = {port: data for port, data in previous_endpoints.items() if int(port) not in closed}
        endpoints.update(current_endpoints)
        if endpoints:
            device.ssl_info = {
                'endpoints': endpoints,
                'has_self_signed_endpoint': any(data.get('is_self_signed') for data in endpoints.values()),
            }
            if device.certificate_record_id is None:
                device.certificate_record_id = next(
                    (data['certificate_id'] for data in endpoints.values() if 'certificate_id' in data), None
                )
        elif not current_tls and (previous_endpoints or (closed and set(previous.open_ports) <= closed)):
            device.ssl_info = {}
            device.certificate_record = None
        elif not current_tls:
            device.ssl_info = previous.ssl_info
            device.certificate_record = previous.certificate_record
    with transaction.atomic():
        DiscoveredDevice.objects.bulk_create(
            observed_devices,
            update_conflicts=True,
            unique_fields=['ip_address'],
            update_fields=['hostname', 'open_ports', 'ssl_info', 'certificate_record', 'last_seen'],
        )


def _save_tls_observations(ssl_info: dict[str, Any]) -> CertificateModel | None:
    """Store every certificate and return the first for legacy inventory views."""
    pki_cert = None
    endpoints = ssl_info.get('endpoints')
    observations = endpoints.values() if endpoints else (ssl_info,)
    for observation in observations:
        if endpoints:
            observation['observed_at'] = timezone.now().isoformat()
        cert_obj = observation.pop('cert_object', None)
        if cert_obj is None:
            continue
        try:
            with transaction.atomic():
                certificate = CertificateModel.save_certificate(cert_obj)
        except Exception:  # noqa: BLE001, S112
            continue
        if endpoints:
            observation['certificate_id'] = certificate.pk
        pki_cert = pki_cert or certificate
    if endpoints:
        ssl_info['has_self_signed_endpoint'] = any(data.get('is_self_signed') for data in endpoints.values())
    return pki_cert


def run_scan(scan_id: str) -> None:
    """Claim one queued scan, honor shared cancellation, and release its state."""
    active = DiscoveryScan.objects.filter(pk=1, scan_id=scan_id, is_running=True)
    if not active.filter(started_at__isnull=True, stop_pending=False).update(started_at=timezone.now()):
        return

    def should_stop() -> bool:
        return not active.filter(stop_pending=False).exists()

    outcome = DiscoveryScan.Outcome.FAILED
    failed_hosts = 0
    try:
        state = active.get()
        ports = list(DiscoveryPort.objects.order_by('port_number').values_list('port_number', flat=True))
        host_count = int(IPv4Address(state.end_ip)) - int(IPv4Address(state.start_ip)) + 1
        validate_scan_size(host_count, len(ports))
        scanner = OTScanner(target_ports=ports)
        batch: list[DiscoveredDevice] = []
        closed_ports: dict[str, set[int]] = {}
        last_flush = float('-inf')
        # Commit completed observations regularly even if the remaining probes time out.
        try:
            for result in scanner.iter_scan_results(state.start_ip, state.end_ip, should_stop=should_stop):
                if should_stop():
                    break
                ssl_info = result.get('ssl_info')
                pki_cert = _save_tls_observations(ssl_info) if ssl_info else None
                closed_ports[result['ip']] = set(result.get('closed_ports', []))
                batch.append(
                    DiscoveredDevice(
                        ip_address=result['ip'],
                        hostname=result.get('hostname') or '',
                        open_ports=result['ports'],
                        ssl_info=ssl_info,
                        certificate_record=pki_cert,
                    )
                )
                if len(batch) >= _WRITE_BATCH_SIZE or monotonic() - last_flush >= 1:
                    _flush_batch(list(batch), closed_ports)
                    last_flush = monotonic()
                    batch.clear()
                    closed_ports.clear()
        finally:
            if batch:
                _flush_batch(batch, closed_ports)
        failed_hosts = scanner.failed_hosts
        if should_stop():
            outcome = DiscoveryScan.Outcome.CANCELLED
        elif failed_hosts >= host_count:
            outcome = DiscoveryScan.Outcome.FAILED
        elif failed_hosts:
            outcome = DiscoveryScan.Outcome.PARTIAL
        else:
            outcome = DiscoveryScan.Outcome.COMPLETE
    finally:
        active.update(
            is_running=False,
            stop_pending=False,
            claimed_at=None,
            started_at=None,
            outcome=outcome,
            failed_hosts=failed_hosts,
        )
