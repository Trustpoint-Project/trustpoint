# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Defines views for managing notifications."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _
from django.views.generic import DeleteView, TemplateView
from django.views.generic.detail import DetailView
from django.views.generic.list import ListView
from django_q.tasks import async_task

from crypto.models import CryptoProviderProfileModel
from home.filters import NotificationFilter, parse_pk
from home.topology_health import DeviceState
from home.topology_summaries import authority_summaries
from management.context_processors import reset_notification_badge_cache
from management.i18n import format_datetime
from management.i18n_context import get_current_user
from management.models import NotificationModel, NotificationStatus
from management.notifications import resolve_notification
from pki.models import CaModel, IssuedCredentialModel
from trustpoint.logger import LoggerMixin
from trustpoint.page_context import PageContextMixin
from trustpoint.settings import UIConfig
from trustpoint.views.base import SortableTableMixin, UserPermissionRequiredMixin, safe_next_url
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
    from django.utils.safestring import SafeString


class NotificationsListView(
    UserPermissionRequiredMixin,
    PageContextMixin,
    SortableTableMixin[NotificationModel],
    LoggerMixin,
    ListView[NotificationModel],
):
    """Dedicated view for listing and filtering notifications under Management."""

    permission_required = AppPermissions.MANAGE_NOTIFICATIONS
    template_name = 'management/notifications/list.html'
    model = NotificationModel
    context_object_name = 'notifications'
    default_sort_param = '-created_at'
    paginate_by = UIConfig.notifications_paginate_by

    page_category = 'management'
    page_name = 'notifications'

    @staticmethod
    def _multi_values(params: Any, key: str) -> list[str]:
        """Normalize repeated or comma-separated filter values."""
        values: list[str] = []
        for raw in params.getlist(key):
            for part in str(raw).split(','):
                value = part.strip()
                if value and value not in values:
                    values.append(value)
        return values

    def get_queryset(self) -> Any:
        """Returns a queryset of NotificationModel instances."""
        all_notifications = NotificationModel.objects.select_related('domain', 'issuing_ca')
        params = self.request.GET.copy()
        for key in ('notification_type', 'notification_source'):
            values = self._multi_values(self.request.GET, key)
            if values:
                params[key] = ','.join(values)
            else:
                params.pop(key, None)
        notification_filter = NotificationFilter(params, queryset=all_notifications)
        qs = notification_filter.qs

        show_unread = self.request.GET.get('unread_only', '') == '1'
        if show_unread:
            qs = qs.filter(statuses__status=NotificationStatus.StatusChoices.NEW).exclude(
                statuses__status=NotificationStatus.StatusChoices.SOLVED,
            )

        self.queryset = qs.prefetch_related('statuses')
        return super().get_queryset()

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseRedirect:
        """Handle POST actions such as 'mark all as read'.

        Args:
            request: The HTTP request object.
            *args: Additional positional arguments.
            **kwargs: Additional keyword arguments.

        Returns:
            A redirect back to the notifications list.
        """
        del args, kwargs

        if not request.user.has_perm(AppPermissions.MANAGE_NOTIFICATIONS):
            raise PermissionDenied

        if 'mark_all_read' in request.POST:
            new_status_qs = NotificationStatus.objects.filter(
                status=NotificationStatus.StatusChoices.NEW,
            )
            if new_status_qs.exists():
                new_status = new_status_qs.first()
                if new_status is not None:
                    new_status.notifications.clear()
                    reset_notification_badge_cache()
                    messages.success(request, _('All notifications marked as read.'))
            else:
                messages.info(request, _('No unread notifications.'))

        return redirect(safe_next_url(request) or reverse('management:notifications'))

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Fetch context data including rendered badges for each notification."""
        context = super().get_context_data(**kwargs)

        for notification in context['notifications']:
            notification.type_badge = self._render_notification_type(notification)
            notification.created = self._render_created_at(notification)

        context['unread_only'] = self.request.GET.get('unread_only', '') == '1'
        context['list_view'] = 'tiles' if self.request.GET.get('view') == 'tiles' else 'table'
        context['selected_notification_types'] = set(self._multi_values(self.request.GET, 'notification_type'))
        context['selected_notification_sources'] = set(self._multi_values(self.request.GET, 'notification_source'))
        context['severity_choices'] = (
            ('CRI', _('Critical')),
            ('WAR', _('Warning')),
            ('INF', _('Info')),
            ('SET', _('Setup')),
        )
        context['source_choices'] = (
            ('S', _('System')),
            ('D', _('Domain')),
            ('E', _('Device')),
            ('I', _('Issuing CA')),
            ('C', _('Certificate')),
        )
        issuing_ca = parse_pk(self.request.GET.get('issuing_ca', ''))
        issuing_ca_filter = CaModel.objects.filter(pk=issuing_ca).first() if issuing_ca is not None else None
        context['issuing_ca_filter'] = issuing_ca_filter
        context['issuing_ca_health'] = None
        if issuing_ca_filter is not None:
            summary = authority_summaries(CaModel.objects.filter(pk=issuing_ca_filter.pk), timezone.now()).get(
                issuing_ca_filter.pk
            )
            if summary is not None and summary.state in (DeviceState.WARNING, DeviceState.CRITICAL):
                context['issuing_ca_health'] = summary

        return context

    @staticmethod
    def _render_created_at(record: NotificationModel) -> SafeString:
        """Render the created_at field with a badge if the status is 'New'."""
        user = get_current_user()
        created_at_display = format_datetime(
            record.created_at,
            date_format=getattr(user, 'date_format', None),
            timezone_name=getattr(user, 'timezone', None),
        )

        if any(status.status == NotificationStatus.StatusChoices.NEW for status in record.statuses.all()):
            # noinspection PyDeprecation
            return format_html('{} <span class="badge bg-secondary">{}</span>', created_at_display, _('New'))

        # noinspection PyDeprecation
        return format_html('{}', created_at_display)

    @staticmethod
    def _render_notification_type(record: NotificationModel) -> SafeString:
        """Render the notification type with a badge according to the type."""
        type_display = record.get_notification_type_display()

        if record.notification_type == NotificationModel.NotificationTypes.CRITICAL:
            badge_class = 'bg-danger'
        elif record.notification_type == NotificationModel.NotificationTypes.WARNING:
            badge_class = 'bg-warning'
        elif record.notification_type == NotificationModel.NotificationTypes.INFO:
            badge_class = 'bg-info'
        else:
            badge_class = 'bg-secondary'

        # noinspection PyDeprecation
        return format_html('<span class="badge {}">{}</span>', badge_class, type_display)


class NotificationDetailsView(
    UserPermissionRequiredMixin, PageContextMixin, LoggerMixin, DetailView[NotificationModel]
):
    """Renders the notification details page."""

    permission_required = AppPermissions.MANAGE_NOTIFICATIONS
    template_name = 'management/notifications/details.html'
    model = NotificationModel
    context_object_name = 'notification'

    page_category = 'management'
    page_name = 'notifications'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds information about the statuses of the Notification."""
        context = super().get_context_data(**kwargs)

        # TODO(AlexHx8472): This should be generated automatically by utilizing a migration # noqa: FIX002
        new_status, _created = NotificationStatus.objects.get_or_create(status='NEW')
        solved_status, _created = NotificationStatus.objects.get_or_create(
            status=NotificationStatus.StatusChoices.SOLVED
        )

        context['is_read'] = new_status not in self.object.statuses.all()
        context['is_solved'] = solved_status in self.object.statuses.all()
        context['notification_statuses'] = self.object.statuses.values_list('status', flat=True)
        fallback = str(reverse_lazy('management:notifications'))
        next_url = safe_next_url(self.request) if getattr(self, 'request', None) else ''
        context['next_url'] = next_url
        context['back_url'] = next_url or fallback

        if self.object.device is None and self.object.certificate is not None:
            issued_credential = (
                IssuedCredentialModel.objects.filter(
                    credential__certificate=self.object.certificate,
                )
                .select_related('device')
                .first()
            )
            if issued_credential is not None:
                context['associated_device'] = issued_credential.device

        return context


class NotificationMarkSolvedView(UserPermissionRequiredMixin, LoggerMixin, TemplateView):
    """Mark a notification solved only after an authorized form submission."""

    http_method_names = ('post',)
    permission_required = AppPermissions.MANAGE_NOTIFICATIONS

    def post(self, request: HttpRequest, *_args: Any, **kwargs: Any) -> HttpResponseRedirect:
        """Save the solved status and return to notification details."""
        notification = get_object_or_404(NotificationModel, pk=kwargs['pk'])
        resolve_notification(notification)
        reset_notification_badge_cache()
        return redirect(
            safe_next_url(request) or reverse('management:notification_details', kwargs={'pk': notification.pk})
        )


class NotificationToggleReadView(UserPermissionRequiredMixin, LoggerMixin, TemplateView):
    """Toggle the read/unread state of a notification and redirect back to its details."""

    http_method_names = ('post',)
    permission_required = AppPermissions.MANAGE_NOTIFICATIONS

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseRedirect:
        """Toggle the NEW status on the notification and redirect to details."""
        del args

        pk = kwargs['pk']
        notification = get_object_or_404(NotificationModel, pk=pk)
        next_url = safe_next_url(request) or reverse('management:notification_details', kwargs={'pk': notification.pk})
        if notification.statuses.filter(status=NotificationStatus.StatusChoices.SOLVED).exists():
            resolve_notification(notification)
            return redirect(next_url)
        new_status, _created = NotificationStatus.objects.get_or_create(status='NEW')

        if new_status in notification.statuses.all():
            notification.statuses.remove(new_status)
            messages.success(request, _('Notification marked as read.'))
        else:
            notification.statuses.add(new_status)
            messages.success(request, _('Notification marked as unread.'))
        reset_notification_badge_cache()

        return redirect(next_url)


class RefreshNotificationsView(UserPermissionRequiredMixin, LoggerMixin, TemplateView):
    """View to execute all notifications and redirect back to notifications list."""

    http_method_names = ('post',)
    permission_required = AppPermissions.MANAGE_NOTIFICATIONS

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseRedirect:
        """Run notification checks after an authorized form submission."""
        del args
        del kwargs

        try:
            async_task('management.tasks.refresh_notifications')
        except Exception:
            self.logger.exception('Could not enqueue notification checks.')
            messages.error(request, _('Could not queue notification checks.'))
        else:
            messages.success(request, _('Notification checks queued.'))

        return redirect(safe_next_url(request) or reverse('management:notifications'))


@method_decorator(transaction.atomic, name='dispatch')
class NotificationDeleteView(UserPermissionRequiredMixin, LoggerMixin, DeleteView[NotificationModel, Any]):
    """View to delete a notification."""

    permission_required = AppPermissions.MANAGE_NOTIFICATIONS

    model: type[NotificationModel] = NotificationModel  # Explicitly set the model type
    template_name = 'management/notifications/confirm_delete.html'
    success_url = reverse_lazy('management:notifications')

    page_category = 'management'
    page_name = 'notifications'

    def get_object(self, queryset: QuerySet[NotificationModel] | None = None) -> NotificationModel:
        """Protect the persisted authentication pause on every deletion request."""
        notification = super().get_object(queryset)
        if notification.event == 'CRYPTO_BACKEND_UNAVAILABLE':
            # Keep the probe's provider lock through validation and the actual deletion.
            CryptoProviderProfileModel.objects.filter(active=True).select_for_update().first()
            notification = super().get_object(queryset)
        if not notification.can_delete:
            raise PermissionDenied(
                _('Correct the token authentication configuration and mark this alert solved before deleting it.')
            )
        return notification

    def delete(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Override delete method to add a success message.

        Args:
            request: The HTTP request object.
            *args: Additional positional arguments.
            **kwargs: Keyword arguments passed to super().delete.

        Returns:
            The HTTP response redirecting to success_url.
        """
        response = super().delete(request, *args, **kwargs)
        reset_notification_badge_cache()
        messages.success(request, _('Notification deleted successfully.'))
        return response
