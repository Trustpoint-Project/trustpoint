# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Report failed workflows and approvals that passed their configured deadline."""

from typing import Any

from django.core.management.base import BaseCommand
from django.db.models import CharField, Exists, OuterRef, Value
from django.db.models.functions import Cast, Concat, Replace, Substr
from django.utils import timezone

from management.models import NotificationConfig, NotificationModel, NotificationStatus
from management.notifications import notify_operational_issue, resolve_stale_events
from workflows2.models import Workflow2Approval, Workflow2Instance


class Command(BaseCommand):
    """Use stored workflow states and approval deadlines without changing execution."""

    help = 'Check failed workflow instances and overdue approval deadlines.'

    def handle(self, *args: Any, **options: Any) -> None:  # noqa: ARG002
        """Deduplicate alerts by workflow instance or approval."""
        if not NotificationConfig.get().enabled:
            return
        failure_prefix = 'WORKFLOW_FAILED_'
        failed_instances = Workflow2Instance.objects.filter(
            status__in=(Workflow2Instance.STATUS_ERROR, Workflow2Instance.STATUS_TIMED_OUT),
        )
        # UUID casts include hyphens on PostgreSQL and omit them on SQLite.
        hex_id = Replace(Cast('pk', CharField()), Value('-'), Value(''))
        failure_event = Concat(
            Value(failure_prefix),
            Substr(hex_id, 1, 8),
            Value('-'),
            Substr(hex_id, 9, 4),
            Value('-'),
            Substr(hex_id, 13, 4),
            Value('-'),
            Substr(hex_id, 17, 4),
            Value('-'),
            Substr(hex_id, 21, 12),
        )
        open_alert = NotificationModel.objects.filter(event=OuterRef('failure_event')).exclude(
            statuses__status=NotificationStatus.StatusChoices.SOLVED,
        )
        unreported_failures = list(
            failed_instances.alias(failure_event=failure_event).filter(~Exists(open_alert)).select_related('definition')
        )
        events = {f'{failure_prefix}{instance.pk}': instance for instance in unreported_failures}
        reported = {
            event: data.get('failure_at')
            for event, data in NotificationModel.objects.filter(event__in=events).values_list('event', 'message_data')
        }
        for event, instance in events.items():
            failure_at = instance.updated_at.isoformat()
            if reported.get(event) == failure_at:
                continue
            notify_operational_issue(
                event,
                NotificationModel.NotificationMessageType.WORKFLOW_FAILED,
                NotificationModel.NotificationTypes.WARNING,
                {'workflow': instance.definition.name, 'instance_id': str(instance.pk), 'failure_at': failure_at},
                strict=True,
            )
        resolve_stale_events(
            prefix=failure_prefix,
            active_events={f'{failure_prefix}{pk}' for pk in failed_instances.values_list('pk', flat=True).iterator()},
        )
        now = timezone.now()
        active_events: set[str] = set()
        for approval in Workflow2Approval.objects.filter(
            expires_at__lte=now,
            status__in=(Workflow2Approval.STATUS_PENDING, Workflow2Approval.STATUS_EXPIRED),
            instance__status=Workflow2Instance.STATUS_AWAITING,
        ).select_related('instance__definition'):
            if approval.expires_at is None:
                continue
            event = f'WORKFLOW_APPROVAL_OVERDUE_{approval.pk}'
            active_events.add(event)
            notify_operational_issue(
                event,
                NotificationModel.NotificationMessageType.WORKFLOW_APPROVAL_OVERDUE,
                NotificationModel.NotificationTypes.WARNING,
                {
                    'workflow': approval.instance.definition.name,
                    'approval_id': str(approval.pk),
                    'expires_at': approval.expires_at.strftime('%Y-%m-%d %H:%M:%S'),
                },
                strict=True,
            )
        resolve_stale_events(prefix='WORKFLOW_APPROVAL_OVERDUE_', active_events=active_events)
        self.stdout.write(self.style.SUCCESS('Workflow notification check completed.'))
