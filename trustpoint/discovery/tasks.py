# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Background network discovery and inventory updates."""

from typing import Any

from django.db import transaction
from django.utils import timezone

from discovery.models import DiscoveredDevice, DiscoveryPort, DiscoveryScan
from discovery.scanner import OTScanner
from pki.models.certificate import CertificateModel

_WRITE_BATCH_SIZE = 200


def _flush_batch(batch: list[DiscoveredDevice]) -> None:
    """Write one batch of hosts, keeping data a failed probe did not observe."""
    previous_rows = {
        row.ip_address: row
        for row in DiscoveredDevice.objects.filter(ip_address__in=[device.ip_address for device in batch])
    }
    for device in batch:
        previous = previous_rows.get(device.ip_address)
        if previous is None:
            continue
        if not device.hostname:
            device.hostname = previous.hostname
        if not device.ssl_info:
            device.ssl_info = previous.ssl_info
        elif 'endpoints' in device.ssl_info:
            endpoints = (previous.ssl_info or {}).get('endpoints', {}) | device.ssl_info['endpoints']
            device.ssl_info['endpoints'] = endpoints
            device.ssl_info['has_self_signed_endpoint'] = any(data.get('is_self_signed') for data in endpoints.values())
        if device.certificate_record is None:
            device.certificate_record = previous.certificate_record
    with transaction.atomic():
        DiscoveredDevice.objects.bulk_create(
            batch,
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

    try:
        state = active.get()
        if should_stop():
            return
        ports = list(DiscoveryPort.objects.order_by('port_number').values_list('port_number', flat=True))
        scanner = OTScanner(target_ports=ports)
        results = scanner.scan_network(state.start_ip, state.end_ip, should_stop=should_stop)
        batch: list[DiscoveredDevice] = []
        for result in results:
            if should_stop():
                break
            ssl_info = result.get('ssl_info')
            pki_cert = _save_tls_observations(ssl_info) if ssl_info else None
            batch.append(
                DiscoveredDevice(
                    ip_address=result['ip'],
                    hostname=result.get('hostname') or '',
                    open_ports=result['ports'],
                    ssl_info=ssl_info,
                    certificate_record=pki_cert,
                )
            )
            if len(batch) >= _WRITE_BATCH_SIZE:
                _flush_batch(batch)
                batch.clear()
        if batch:
            _flush_batch(batch)
    finally:
        active.update(is_running=False, stop_pending=False, claimed_at=None, started_at=None)
