# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Context processors for the management app."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.core.cache import cache
from django.db.models import Count, Q

from management.models import NotificationModel, NotificationStatus
from management.notifications import NOTIFICATION_BADGE_CACHE_KEY, check_notification_cycle

if TYPE_CHECKING:
    from django.http import HttpRequest

_CYCLE_CHECK_INTERVAL_SECONDS = 60
_BADGE_CACHE_INTERVAL_SECONDS = 30
_CYCLE_CHECK_CACHE_KEY = 'management.notification_cycle_checked'


def reset_notification_badge_cache() -> None:
    """Clear the shared badge cache and cycle-check marker."""
    cache.delete(NOTIFICATION_BADGE_CACHE_KEY)
    cache.delete(_CYCLE_CHECK_CACHE_KEY)


def notification_alerts(request: HttpRequest) -> dict[str, Any]:
    """Provide counts of unread warning and critical notifications for the global header."""
    if not hasattr(request, 'user') or not request.user.is_authenticated:
        return {}

    if cache.add(_CYCLE_CHECK_CACHE_KEY, '1', timeout=_CYCLE_CHECK_INTERVAL_SECONDS):
        check_notification_cycle()

    counts = cache.get(NOTIFICATION_BADGE_CACHE_KEY)
    if not isinstance(counts, dict):
        aggregate = (
            NotificationModel.objects.filter(
                statuses__status=NotificationStatus.StatusChoices.NEW,
                notification_type__in=[
                    NotificationModel.NotificationTypes.CRITICAL,
                    NotificationModel.NotificationTypes.WARNING,
                ],
            )
            .exclude(statuses__status=NotificationStatus.StatusChoices.SOLVED)
            .aggregate(
                critical=Count(
                    'pk', filter=Q(notification_type=NotificationModel.NotificationTypes.CRITICAL), distinct=True
                ),
                warning=Count(
                    'pk', filter=Q(notification_type=NotificationModel.NotificationTypes.WARNING), distinct=True
                ),
            )
        )
        counts = {
            'notification_alert_critical_count': aggregate['critical'],
            'notification_alert_warning_count': aggregate['warning'],
            'notification_alert_total': aggregate['critical'] + aggregate['warning'],
        }
        cache.set(NOTIFICATION_BADGE_CACHE_KEY, counts, timeout=_BADGE_CACHE_INTERVAL_SECONDS)

    return dict(counts)


def ui_config(request: HttpRequest) -> dict[str, Any]:
    """Provide UI configuration for use in templates."""
    if not hasattr(request, 'user') or not request.user.is_authenticated:
        return {}

    return {
        'is_simplified_mode': request.user.view_mode == 'simplified',
    }
