# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Forward audit hash chain entries to one external SIEM destination.

Forwarding reuses the existing signed audit records; it does not create a second
event stream or re-sign entries. Batches are delivered at least once, so the
destination must deduplicate on ``entry_hash`` (and may verify the chain using
``sequence`` and ``previous_hash``).
"""

from __future__ import annotations

import logging
import signal
import threading
import time
from contextlib import contextmanager
from datetime import timedelta
from http import HTTPStatus
from typing import TYPE_CHECKING, Any

from django.db import OperationalError, transaction
from django.utils import timezone
from django_q.models import Schedule

from management.models.audit_forwarding import AuditForwardingConfig
from management.models.audit_log import AuditLog
from util.http import RequestsWebhookAdapter
from util.scheduling import upsert_schedule

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from django.db.models import QuerySet

logger = logging.getLogger('trustpoint.audit.forwarding')

SCHEDULE_NAME = 'trustpoint-audit-forwarding'
BATCH_SIZE = 100
MAX_BATCHES_PER_RUN = 20
# Stay well below the 120 s Django-Q task timeout even when a batch uses its full timeout.
MAX_RUN_SECONDS = AuditForwardingConfig.MAX_TIMEOUT_SECONDS
MAX_ERROR_LENGTH = 1000


def build_event(entry: AuditLog) -> dict[str, Any]:
    """Return the forwardable form of one audit entry: its hashed payload plus the entry hash."""
    return entry.entry_payload() | {'entry_hash': entry.entry_hash}


def _build_batch(entries: Iterable[AuditLog]) -> list[dict[str, Any]]:
    return [build_event(entry) for entry in entries]


def _headers(config: AuditForwardingConfig) -> dict[str, str]:
    if not config.authorization_header:
        return {}
    return {'Authorization': config.authorization_header}


def _current_delivery(config: AuditForwardingConfig) -> QuerySet[AuditForwardingConfig]:
    """Match the destination and cursor observed when the batch started."""
    return AuditForwardingConfig.objects.filter(
        pk=config.pk,
        last_forwarded_sequence=config.last_forwarded_sequence,
        enabled=True,
        target_url=config.target_url,
        updated_at=config.updated_at,
    )


def _record_failure(config: AuditForwardingConfig, message: str) -> None:
    """Persist a bounded diagnostic and leave the cursor so the batch is retried."""
    try:
        _current_delivery(config).update(
            last_attempt_at=timezone.now(),
            last_error=message[:MAX_ERROR_LENGTH],
        )
    except Exception:
        logger.warning('Could not record audit forwarding failure.', exc_info=True)
    logger.warning('Audit event forwarding failed: %s', message[:MAX_ERROR_LENGTH])


@contextmanager
def _delivery_deadline(seconds: int) -> Iterator[None]:
    """Interrupt network I/O before the process-level Django-Q task deadline."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def timed_out(_signum: int, _frame: object) -> None:
        msg = 'Audit collector did not respond within the delivery deadline.'
        raise TimeoutError(msg)

    previous = signal.signal(signal.SIGALRM, timed_out)
    previous_delay, previous_interval = signal.getitimer(signal.ITIMER_REAL)
    started = time.monotonic()
    signal.setitimer(signal.ITIMER_REAL, min(seconds, previous_delay) if previous_delay else seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        if previous_delay:
            signal.setitimer(
                signal.ITIMER_REAL,
                max(0.001, previous_delay - (time.monotonic() - started)),
                previous_interval,
            )


def forward_pending_events(
    config: AuditForwardingConfig | None = None,
    adapter: RequestsWebhookAdapter | None = None,
) -> int:
    """Send events after the stored cursor; return the number of forwarded entries.

    The cursor only advances after a successful delivery, so a failed or
    unavailable destination is retried on the next run in sequence order.
    """
    config = config or AuditForwardingConfig.get()
    if not config.enabled or not config.target_url:
        return 0
    client = adapter or RequestsWebhookAdapter(enforce_ssrf_policy=False)
    forwarded = 0
    deadline = timezone.now() + timedelta(seconds=MAX_RUN_SECONDS)
    for _batch_number in range(MAX_BATCHES_PER_RUN):
        if timezone.now() >= deadline:
            break
        config.refresh_from_db()
        if not config.enabled or not config.target_url:
            break
        entries = list(
            AuditLog.objects.filter(sequence__gt=config.last_forwarded_sequence).order_by('sequence')[:BATCH_SIZE]
        )
        remaining_seconds = int((deadline - timezone.now()).total_seconds())
        if not entries or remaining_seconds < 1:
            break
        try:
            timeout = min(config.timeout_seconds, remaining_seconds)
            with _delivery_deadline(timeout):
                response = client.request(
                    method='POST',
                    url=config.target_url,
                    headers=_headers(config),
                    body=_build_batch(entries),
                    timeout_seconds=timeout,
                )
        except Exception as error:  # noqa: BLE001 - forwarding must never break the caller
            _record_failure(config, f'{type(error).__name__}: {error}')
            return forwarded
        if not HTTPStatus.OK <= response.status_code < HTTPStatus.MULTIPLE_CHOICES:
            _record_failure(config, f'Destination returned HTTP {response.status_code}: {response.body!r}')
            return forwarded
        now = timezone.now()
        # Compare-and-swap so a slower concurrent run cannot move the cursor backwards.
        updated = _current_delivery(config).update(
            last_forwarded_sequence=entries[-1].sequence,
            last_attempt_at=now,
            last_success_at=now,
            last_error='',
            updated_at=now,
        )
        if not updated:
            logger.info('Another audit forwarding run advanced the cursor first; stopping.')
            return forwarded
        config.last_forwarded_sequence = entries[-1].sequence
        config.last_attempt_at = now
        config.last_success_at = now
        config.last_error = ''
        forwarded += len(entries)
        if len(entries) < BATCH_SIZE:
            break
    return forwarded


def sync_forwarding_schedule(*, enabled: bool, interval_minutes: int) -> None:
    """Create or remove the periodic forwarding task."""
    try:
        with transaction.atomic():
            AuditForwardingConfig.objects.select_for_update().get(pk=1)
            Schedule.objects.filter(name=SCHEDULE_NAME).delete()
            if enabled:
                upsert_schedule(
                    name=SCHEDULE_NAME,
                    func='management.tasks.forward_audit_events',
                    defaults={
                        'schedule_type': Schedule.MINUTES,
                        'minutes': max(1, interval_minutes),
                        'next_run': timezone.now(),
                        'repeats': -1,
                    },
                )
    except (OperationalError, RuntimeError, ValueError):
        logger.warning('Could not synchronize the audit forwarding schedule.', exc_info=True)
