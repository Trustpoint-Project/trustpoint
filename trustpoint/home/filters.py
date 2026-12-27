# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Contains custom filter sets to filter model data based on various criteria."""

from datetime import timedelta
from typing import ClassVar

import django_filters
from django.db.models import QuerySet
from django.utils import timezone

from management.models import NotificationModel, NotificationStatus


def parse_pk(value: str) -> int | None:
    """Parse a bounded positive database primary key from a query value."""
    if not value.isascii() or not value.isdecimal() or len(value) > len(str(2**63 - 1)):
        return None
    number = int(value)
    return number if number < 2**63 else None


class NotificationFilter(django_filters.FilterSet):
    """Filters notifications based on various criteria such as date range and status."""

    notification_type = django_filters.CharFilter(method='filter_by_multiple_types', label='Notification Type')
    notification_source = django_filters.CharFilter(method='filter_by_multiple_sources', label='Notification Source')
    issuing_ca = django_filters.CharFilter(method='filter_by_issuing_ca', label='Issuing CA')
    date_range = django_filters.CharFilter(method='filter_by_date_range', label='Date Range')
    is_read = django_filters.BooleanFilter(method='filter_by_read_state', label='Read')
    is_solved = django_filters.BooleanFilter(method='filter_by_solved_state', label='Solved')

    class Meta:
        """Configures the filter set's model and fields for filtering."""

        model = NotificationModel
        fields: ClassVar[list[str]] = ['notification_type', 'notification_source', 'issuing_ca']

    @staticmethod
    def filter_by_multiple_types(
        queryset: QuerySet[NotificationModel], _: str, value: str
    ) -> QuerySet[NotificationModel]:
        """Split the comma-separated values into a list for types.

        Args:
            queryset: The queryset of `NotificationModel`.
            _: A placeholder parameter for type.
            value: The value to filter the queryset by.

        Returns:
            The filtered queryset based on the provided value.
        """
        if value:
            types = value.split(',')
            return queryset.filter(notification_type__in=types)
        return queryset

    @staticmethod
    def filter_by_multiple_sources(
        queryset: QuerySet[NotificationModel], _: str, value: str
    ) -> QuerySet[NotificationModel]:
        """Split the comma-separated values into a list for sources.

        Args:
            queryset: The queryset of `NotificationModel`.
            _: A placeholder parameter for type.
            value: The value to filter the queryset by.

        Returns:
            The filtered queryset based on the provided value.
        """
        if value:
            sources = value.split(',')
            return queryset.filter(notification_source__in=sources)
        return queryset

    @staticmethod
    def filter_by_issuing_ca(queryset: QuerySet[NotificationModel], _: str, value: str) -> QuerySet[NotificationModel]:
        """Filter notifications by the numeric primary key of their issuing CA."""
        pk = parse_pk(value)
        if pk is not None:
            return queryset.filter(issuing_ca_id=pk)
        return queryset

    @staticmethod
    def filter_by_read_state(
        queryset: QuerySet[NotificationModel],
        _: str,
        value: bool | None,  # noqa: FBT001 - filter signature is fixed
    ) -> QuerySet[NotificationModel]:
        """Filter by whether the NEW status is still attached."""
        if value is None:
            return queryset
        if value:
            return queryset.exclude(statuses__status=NotificationStatus.StatusChoices.NEW)
        return queryset.filter(statuses__status=NotificationStatus.StatusChoices.NEW)

    @staticmethod
    def filter_by_solved_state(
        queryset: QuerySet[NotificationModel],
        _: str,
        value: bool | None,  # noqa: FBT001 - filter signature is fixed
    ) -> QuerySet[NotificationModel]:
        """Filter by whether the SOLVED status is attached."""
        if value is None:
            return queryset
        if value:
            return queryset.filter(statuses__status=NotificationStatus.StatusChoices.SOLVED)
        return queryset.exclude(statuses__status=NotificationStatus.StatusChoices.SOLVED)

    @staticmethod
    def filter_by_date_range(queryset: QuerySet[NotificationModel], _: str, value: str) -> QuerySet[NotificationModel]:
        """Filter the given QuerySet by date range.

        Args:
            queryset: The queryset of `NotificationModel`.
            _: A placeholder parameter for type.
            value: The value to filter the queryset by.

        Returns:
            The filtered queryset based on the provided value.
        """
        now = timezone.now()
        if value == 'today':
            return queryset.filter(created_at__date=timezone.localdate(now))
        if value == 'last7days':
            return queryset.filter(created_at__gte=now - timedelta(days=7))
        if value == 'last30days':
            return queryset.filter(created_at__gte=now - timedelta(days=30))
        if value == 'all':
            return queryset  # No filtering, return all
        return queryset
