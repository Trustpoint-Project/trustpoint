# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Coordinate network scans across web and background worker processes."""

from datetime import timedelta
from ipaddress import IPv4Address
from typing import Any
from uuid import uuid4

from django.db import transaction
from django.utils import timezone
from django_q.tasks import async_task

from discovery.models import DiscoveryPort, DiscoveryScan
from discovery.scanner import OTScanner

SCAN_RUN_TIMEOUT_SECONDS = 1800
MAX_SCAN_HOSTS = 4096


def validate_scan_size(host_count: int, port_count: int) -> None:
    """Reserve time for connection and handshake timeouts plus result persistence."""
    host_batches = (host_count + OTScanner.DEFAULT_WORKERS - 1) // OTScanner.DEFAULT_WORKERS
    probe_seconds = host_batches * port_count * (2 * OTScanner.DEFAULT_TIMEOUT)
    if probe_seconds > SCAN_RUN_TIMEOUT_SECONDS * 0.8:
        msg = 'This address range and port list exceed the scan time limit. Narrow the address range.'
        raise ValueError(msg)


class ScanManager:
    """Manage one active scan using database state and the existing ORM job queue."""

    @staticmethod
    def _expire_crashed_scan() -> None:
        # Django-Q kills timed-out workers; allow its termination buffer before releasing ownership.
        now = timezone.now()
        run_cutoff = now - timedelta(seconds=SCAN_RUN_TIMEOUT_SECONDS + 10)
        DiscoveryScan.objects.filter(pk=1, is_running=True, started_at__lte=run_cutoff).update(
            is_running=False,
            stop_pending=False,
            claimed_at=None,
            started_at=None,
            outcome=DiscoveryScan.Outcome.FAILED,
        )

    @classmethod
    @transaction.atomic
    def begin_scan(cls, start_ip: str, end_ip: str) -> bool:
        """Atomically reserve and enqueue a scan unless another scan is active."""
        start, end = IPv4Address(start_ip), IPv4Address(end_ip)
        if start > end:
            msg = 'The end address must not precede the start address.'
            raise ValueError(msg)
        host_count = int(end) - int(start) + 1
        if host_count > MAX_SCAN_HOSTS:
            msg = f'A scan may cover at most {MAX_SCAN_HOSTS} addresses. Narrow the range.'
            raise ValueError(msg)
        validate_scan_size(host_count, DiscoveryPort.objects.count())
        cls._expire_crashed_scan()
        DiscoveryScan.objects.get_or_create(pk=1)
        scan_id = uuid4()
        claimed = DiscoveryScan.objects.filter(pk=1, is_running=False).update(
            scan_id=scan_id,
            is_running=True,
            stop_pending=False,
            claimed_at=timezone.now(),
            started_at=None,
            start_ip=str(start),
            end_ip=str(end),
            outcome='',
            failed_hosts=0,
        )
        if not claimed:
            return False
        async_task('discovery.tasks.run_scan', str(scan_id), timeout=SCAN_RUN_TIMEOUT_SECONDS, ack_failure=True)
        return True

    @staticmethod
    @transaction.atomic
    def request_stop() -> None:
        """Signal a running worker or cancel a scan that has not started yet."""
        DiscoveryScan.objects.filter(pk=1, is_running=True).update(stop_pending=True)
        DiscoveryScan.objects.filter(pk=1, is_running=True, started_at__isnull=True).update(
            is_running=False,
            stop_pending=False,
            outcome=DiscoveryScan.Outcome.CANCELLED,
        )

    @classmethod
    def get_state(cls) -> dict[str, Any]:
        """Read the same scan state from every web process."""
        cls._expire_crashed_scan()
        state, _created = DiscoveryScan.objects.get_or_create(pk=1)
        return {
            'scan_running': state.is_running,
            'stop_pending': state.stop_pending,
            'start_ip': state.start_ip,
            'end_ip': state.end_ip,
            'outcome': state.get_outcome_display(),
            'failed_hosts': state.failed_hosts,
        }
