# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Keep workflow approval timeouts firing without a browser page open."""

from __future__ import annotations

from typing import Any

from django.conf import settings
from django.db import DatabaseError
from django.db.models.signals import post_migrate
from django.dispatch import receiver
from django.utils import timezone
from django_q.models import Schedule

from util.scheduling import upsert_schedule
from workflows2.services.runtime import expire_pending_approvals

SCHEDULE_NAME = 'workflow_approval_expiry_check'


@receiver(post_migrate)
def restore_approval_expiry_schedule(sender: Any, **kwargs: Any) -> None:
    """Install the recurring approval-timeout sweep after operational migrations."""
    if getattr(sender, 'label', None) != 'workflows2' or settings.TRUSTPOINT_IS_BOOTSTRAP:
        return
    registry = kwargs.get('apps')
    if registry is None:
        return
    try:
        registry.get_model('workflows2', 'Workflow2Approval')
        registry.get_model('django_q', 'Schedule')
    except LookupError:
        return
    try:
        if not Schedule.objects.filter(name=SCHEDULE_NAME).exists():
            upsert_schedule(
                name=SCHEDULE_NAME,
                func='workflows2.integrations.approvals.expire_due_approvals',
                defaults={
                    'schedule_type': Schedule.MINUTES,
                    'minutes': 1,
                    'repeats': -1,
                    'next_run': timezone.now(),
                },
            )
    except DatabaseError:
        return


def expire_due_approvals() -> None:
    """Run the bounded approval-timeout sweep from Django-Q."""
    expire_pending_approvals()
