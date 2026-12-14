# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Idempotent named Django-Q scheduling."""

from datetime import timedelta

import pytest
from django.utils import timezone
from django_q.models import Schedule

from util.scheduling import upsert_schedule

pytestmark = pytest.mark.django_db


def test_upsert_schedule_keeps_one_row_and_updates_defaults() -> None:
    """Duplicate names left by a race collapse to the newest row."""
    for _ in range(2):
        Schedule.objects.create(
            name='same-name',
            func='management.tasks.forward_audit_events',
            args='',
            schedule_type=Schedule.ONCE,
            next_run=timezone.now(),
        )

    schedule = upsert_schedule(
        name='same-name',
        func='management.tasks.forward_audit_events',
        defaults={
            'schedule_type': Schedule.MINUTES,
            'minutes': 5,
            'repeats': -1,
            'next_run': timezone.now() + timedelta(minutes=5),
        },
    )

    assert Schedule.objects.filter(name='same-name').count() == 1
    assert schedule.minutes == 5
    assert schedule.repeats == -1
