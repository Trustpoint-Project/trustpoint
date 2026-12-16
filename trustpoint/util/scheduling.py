# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Idempotent Django-Q schedule upserts."""

from __future__ import annotations

from typing import Any

from django.db import IntegrityError, transaction
from django_q.models import Schedule


def upsert_schedule(*, name: str, func: str, defaults: dict[str, Any]) -> Schedule:
    """Create or replace one named schedule and collapse duplicate names.

    ``django_q.tasks.schedule`` checks for the name and then inserts, which
    races under concurrent saves. SQLite also ignores ``select_for_update`` and
    has no unique constraint on the name, so collapse any duplicates once the
    upsert has finished.
    """
    defaults = {'func': func, **defaults}
    existing = Schedule.objects.filter(name=name).order_by('-pk').values_list('pk', flat=True).first()
    if existing is not None:
        Schedule.objects.filter(name=name).exclude(pk=existing).delete()
    try:
        with transaction.atomic():
            schedule, _created = Schedule.objects.update_or_create(name=name, defaults=defaults)
    except IntegrityError:
        Schedule.objects.filter(name=name).update(**defaults)
        schedule = Schedule.objects.filter(name=name).order_by('-pk').first()
        if schedule is None:  # pragma: no cover - defensive against a concurrent delete
            raise
    duplicates = list(Schedule.objects.filter(name=name).order_by('-pk').values_list('pk', flat=True)[1:])
    if duplicates:
        Schedule.objects.filter(pk__in=duplicates).delete()
    return schedule
