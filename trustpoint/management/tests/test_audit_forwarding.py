# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Audit event forwarding tests."""

from __future__ import annotations

from typing import Any

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse
from django_q.models import Schedule

from management.models.audit_forwarding import AuditForwardingConfig
from management.models.audit_log import AuditLog
from management.services.audit_forwarding import (
    BATCH_SIZE,
    SCHEDULE_NAME,
    build_event,
    forward_pending_events,
    sync_forwarding_schedule,
)
from util.http import WebhookResponse

pytestmark = pytest.mark.django_db

FORWARDED_COUNT = 3
INTERVAL_MINUTES = 5


class FakeAdapter:
    """Record forwarded bodies and return a fixed response."""

    def __init__(self, status_code: int = 204, error: Exception | None = None) -> None:
        """Store the response to return and the call log."""
        self.status_code = status_code
        self.error = error
        self.requests: list[dict[str, Any]] = []

    def request(self, **kwargs: Any) -> WebhookResponse:
        """Capture the call and return the configured result."""
        self.requests.append(kwargs)
        if self.error is not None:
            raise self.error
        return WebhookResponse(status_code=self.status_code, body='', headers={})


@pytest.fixture
def config() -> AuditForwardingConfig:
    """Return an enabled configuration row."""
    config = AuditForwardingConfig.get()
    config.enabled = True
    config.target_url = 'https://siem.example.com/events'
    config.save()
    return config


def add_entries(config: AuditForwardingConfig, count: int) -> list[AuditLog]:
    """Append ``count`` audit entries so there is something to forward."""
    return [
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.EXTERNAL_EVENT,
            target=config,
            target_display=f'Event {index}',
            details={'index': index},
        )
        for index in range(count)
    ]


def test_forwards_pending_entries_in_order_and_advances_cursor(config: AuditForwardingConfig) -> None:
    """One batch carries every pending entry and moves the cursor."""
    entries = add_entries(config, FORWARDED_COUNT)
    adapter = FakeAdapter()

    forwarded = forward_pending_events(config, adapter)

    assert forwarded == FORWARDED_COUNT
    assert len(adapter.requests) == 1
    body = adapter.requests[0]['body']
    assert [event['sequence'] for event in body] == [entry.sequence for entry in entries]
    assert adapter.requests[0]['headers'] == {}
    config.refresh_from_db()
    assert config.last_forwarded_sequence == entries[-1].sequence
    assert config.last_error == ''
    assert config.last_success_at is not None


def test_backlog_is_sent_in_batches_and_advances_the_cursor_per_batch(config: AuditForwardingConfig) -> None:
    """A backlog larger than one batch is split and the cursor never skips an entry."""
    entries = add_entries(config, BATCH_SIZE + 1)
    adapter = FakeAdapter()

    forwarded = forward_pending_events(config, adapter)

    assert forwarded == BATCH_SIZE + 1
    assert [len(request['body']) for request in adapter.requests] == [BATCH_SIZE, 1]
    config.refresh_from_db()
    assert config.last_forwarded_sequence == entries[-1].sequence


def test_payload_carries_the_chain_fields(config: AuditForwardingConfig) -> None:
    """The forwarded event is the hashed audit payload plus its entry hash."""
    entry = add_entries(config, 1)[0]

    event = build_event(entry)

    assert event['entry_hash'] == entry.entry_hash
    assert event['previous_hash'] == entry.previous_hash
    assert event['operation_type'] == AuditLog.OperationType.EXTERNAL_EVENT


def test_delivery_failure_keeps_the_cursor_and_records_the_error(config: AuditForwardingConfig) -> None:
    """A transport error retains the pending batch for the next run."""
    add_entries(config, 2)
    adapter = FakeAdapter(error=RuntimeError('destination unreachable'))

    assert forward_pending_events(config, adapter) == 0

    config.refresh_from_db()
    assert config.last_forwarded_sequence == 0
    assert 'destination unreachable' in config.last_error


def test_non_2xx_response_is_retried(config: AuditForwardingConfig) -> None:
    """A rejecting destination is recorded and retried, then cleared on success."""
    add_entries(config, 1)
    adapter = FakeAdapter(status_code=503)

    assert forward_pending_events(config, adapter) == 0

    config.refresh_from_db()
    assert config.last_forwarded_sequence == 0
    assert 'HTTP 503' in config.last_error

    retry = FakeAdapter()
    assert forward_pending_events(config, retry) == 1
    config.refresh_from_db()
    assert config.last_error == ''


def test_disabled_config_forwards_nothing(config: AuditForwardingConfig) -> None:
    """Disabling forwarding stops outbound requests without losing the cursor."""
    add_entries(config, 1)
    config.enabled = False
    config.save()
    adapter = FakeAdapter()

    assert forward_pending_events(config, adapter) == 0
    assert adapter.requests == []


def test_authorization_header_is_sent_verbatim(config: AuditForwardingConfig) -> None:
    """The stored header value is forwarded unchanged, whatever the scheme."""
    add_entries(config, 1)
    config.authorization_header = 'Basic dXNlcjpwYXNz'  # noqa: S105 - test fixture, not a credential
    config.save()
    adapter = FakeAdapter()

    forward_pending_events(config, adapter)

    assert adapter.requests[0]['headers'] == {'Authorization': 'Basic dXNlcjpwYXNz'}


def test_schedule_follows_the_enabled_flag() -> None:
    """The periodic task exists only while forwarding is enabled."""
    AuditForwardingConfig.get()

    sync_forwarding_schedule(enabled=True, interval_minutes=INTERVAL_MINUTES)
    schedule_entry = Schedule.objects.get(name=SCHEDULE_NAME)
    assert schedule_entry.minutes == INTERVAL_MINUTES
    assert schedule_entry.repeats == -1

    sync_forwarding_schedule(enabled=False, interval_minutes=INTERVAL_MINUTES)
    assert not Schedule.objects.filter(name=SCHEDULE_NAME).exists()


def test_admin_saves_settings_and_records_the_change(django_capture_on_commit_callbacks: Any) -> None:
    """Saving the form stores the token encrypted and audits the change."""
    user = get_user_model().objects.create_superuser(username='audit-forwarding-admin', password='test-password')
    client = Client()
    client.force_login(user)

    with django_capture_on_commit_callbacks(execute=True):
        response = client.post(
            reverse('management:audit-log-forwarding'),
            {
                'enabled': 'on',
                'target_url': 'https://siem.example.com/events',
                'authorization_header': 'Bearer collector-token',  # noqa: S105 - test fixture, not a credential
                'interval_minutes': INTERVAL_MINUTES,
                'timeout_seconds': 5,
            },
        )

    assert response.status_code == 302
    config = AuditForwardingConfig.get()
    assert config.enabled
    assert config.authorization_header == 'Bearer collector-token'
    assert Schedule.objects.filter(name=SCHEDULE_NAME).exists()
    entry = AuditLog.objects.filter(operation_type=AuditLog.OperationType.AUDIT_FORWARDING_CONFIG_UPDATED)
    assert entry.get().details['authorization_configured'] is True

    page = client.get(reverse('management:audit-log-forwarding'))
    assert page.status_code == 200
    assert b'collector-token' not in page.content


def test_blank_token_keeps_the_stored_value() -> None:
    """Submitting an empty token field does not clear the stored secret."""
    AuditForwardingConfig.objects.update_or_create(
        pk=1,
        defaults={
            'enabled': True,
            'target_url': 'https://siem.example.com/events',
            'authorization_header': 'stored',
        },
    )
    user = get_user_model().objects.create_superuser(username='audit-forwarding-keep', password='test-password')
    client = Client()
    client.force_login(user)

    response = client.post(
        reverse('management:audit-log-forwarding'),
        {
            'enabled': 'on',
            'target_url': 'https://siem.example.com/events',
            'authorization_header': '',
            'interval_minutes': INTERVAL_MINUTES,
            'timeout_seconds': 5,
        },
    )

    assert response.status_code == 302
    assert AuditForwardingConfig.get().authorization_header == 'stored'


def test_stale_in_memory_cursor_cannot_move_backwards(config: AuditForwardingConfig) -> None:
    """A slow run with an old cursor must not overwrite a newer cursor."""
    add_entries(config, FORWARDED_COUNT)
    stale = AuditForwardingConfig.objects.get(pk=config.pk)
    AuditForwardingConfig.objects.filter(pk=config.pk).update(last_forwarded_sequence=FORWARDED_COUNT)
    stale.last_forwarded_sequence = 0
    adapter = FakeAdapter()

    forwarded = forward_pending_events(stale, adapter)

    assert forwarded == 0
    assert adapter.requests == []
    assert AuditForwardingConfig.objects.get(pk=config.pk).last_forwarded_sequence == FORWARDED_COUNT
