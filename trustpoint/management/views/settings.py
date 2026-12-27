# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Settings views with dedicated views for each setting type."""

from __future__ import annotations

import logging
import smtplib
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.management import call_command
from django.db import connection, transaction
from django.shortcuts import redirect
from django.urls import reverse_lazy
from django.utils import timezone
from django.utils.timezone import now
from django.utils.translation import gettext as _
from django.views import View
from django.views.generic import TemplateView
from django.views.generic.edit import FormView

from management.forms import (
    AccountSecurityConfigForm,
    LoggingConfigForm,
    NotificationConfigForm,
    PrometheusConfigForm,
    SecurityConfigForm,
    SmtpEmailConfigForm,
    SmtpEmailTestForm,
    WorkflowExecutionConfigForm,
)
from management.models import (
    AccountSecurityConfig,
    LoggingConfig,
    NotificationConfig,
    PrometheusConfig,
    SecurityConfig,
    SmtpEmailConfig,
)
from management.models.workflows2 import WorkflowExecutionConfig
from management.security.features import AutoGenPkiFeature
from management.security.mixins import SecurityLevelMixin
from management.security_change_audit import record_operational_settings_change, security_change
from mcp_api.audit import record_mcp_event
from mcp_api.auth import is_admin_user
from mcp_api.config import (
    authorization_server_metadata_url,
    mcp_resource_url,
    oauth_issuer,
    protected_resource_metadata_url,
    token_endpoint,
)
from mcp_api.forms import McpServerConfigForm
from mcp_api.models import McpServerConfig
from trustpoint.logger import LoggerMixin
from trustpoint.page_context import PageContextMixin
from trustpoint.views.base import UserPermissionRequiredMixin
from users.permissions import AppPermissions
from workflows2.integrations.management import emit_security_changed, emit_settings_toggle
from workflows2.models import Workflow2WorkerHeartbeat

if TYPE_CHECKING:
    from datetime import datetime

    from django.http import HttpRequest, HttpResponse

APP_STARTED_AT = timezone.now()
BYTE_UNIT = 1024
MIN_PARTS_COUNT = 2


def format_uptime(started_at: datetime) -> str:
    """Return a human-readable uptime string."""
    delta = timezone.now() - started_at
    total_seconds = int(delta.total_seconds())

    days, remainder = divmod(total_seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, seconds = divmod(remainder, 60)

    if days > 0:
        return f'{days}d {hours}h {minutes}m {seconds}s'
    if hours > 0:
        return f'{hours}h {minutes}m {seconds}s'
    return f'{minutes}m {seconds}s'


def format_bytes(size: int) -> str:
    """Convert bytes into a human-readable string."""
    units = ['B', 'KB', 'MB', 'GB', 'TB']
    value = float(size)

    for unit in units:
        if value < BYTE_UNIT or unit == units[-1]:
            if unit == 'B':
                return f'{int(value)} {unit}'
            return f'{value:.2f} {unit}'
        value /= BYTE_UNIT

    return f'{size} B'


def get_database_size() -> str:
    """Return the size of the current database."""
    if connection.vendor != 'postgresql':
        return 'Unavailable'

    with connection.cursor() as cursor:
        cursor.execute('SELECT pg_database_size(current_database())')
        row = cursor.fetchone()

    size_bytes = row[0] if row else 0
    return format_bytes(size_bytes)


def read_int_file(path: str) -> int:
    """Read an integer value from a file."""
    return int(Path(path).read_text(encoding='utf-8').strip())


def read_text_file(path: str) -> str:
    """Read a text value from a file."""
    return Path(path).read_text(encoding='utf-8').strip()


def get_memory_metrics() -> dict[str, str | bool]:
    """Return memory usage metrics for container environments."""
    try:
        current_bytes = read_int_file('/sys/fs/cgroup/memory.current')
        max_raw = read_text_file('/sys/fs/cgroup/memory.max')
        stat_content = read_text_file('/sys/fs/cgroup/memory.stat')
    except FileNotFoundError:
        # try the older cgroup v1 paths for compatibility
        try:
            current_bytes = read_int_file('/sys/fs/cgroup/memory/memory.usage_in_bytes')
            max_raw = read_text_file('/sys/fs/cgroup/memory/memory.limit_in_bytes')
            stat_content = read_text_file('/sys/fs/cgroup/memory/memory.stat')
        except FileNotFoundError:
            return {
                'memory_available': False,
                'memory_message': 'This metric is only available when running inside a container.',
                'memory_usage': '',
                'memory_usage_number': '',
                'memory_usage_unit': '',
                'memory_limit': '',
                'memory_anon': '',
                'memory_file': '',
                'memory_kernel': '',
            }

    stat_values: dict[str, int] = {}
    for line in stat_content.splitlines():
        parts = line.split()
        if len(parts) >= MIN_PARTS_COUNT:
            key = parts[0]
            value = parts[1]
            if value.isdigit():
                stat_values[key] = int(value)

    current_display = format_bytes(current_bytes)
    current_number, current_unit = current_display.split(' ', 1)

    anon_display = format_bytes(stat_values.get('anon', 0))
    file_display = format_bytes(stat_values.get('file', 0))
    kernel_display = format_bytes(stat_values.get('kernel', 0))

    if max_raw == 'max' or int(max_raw) >= 1 << 60:  # treat very large limits as unlimited
        limit_display = 'Unlimited'
    else:
        limit_bytes = int(max_raw)
        limit_display = format_bytes(limit_bytes)

    return {
        'memory_available': True,
        'memory_message': '',
        'memory_usage': current_display,
        'memory_usage_number': current_number,
        'memory_usage_unit': current_unit,
        'memory_limit': limit_display,
        'memory_anon': anon_display,
        'memory_file': file_display,
        'memory_kernel': kernel_display,
    }


def get_disk_metrics() -> dict[str, str | bool]:
    """Return disk I/O metrics for container environments."""
    try:
        content = read_text_file('/sys/fs/cgroup/io.stat')
    except FileNotFoundError:
        return {
            'disk_available': False,
            'disk_message': 'This metric is only available when running inside a container (using cgroup v2).',
            'disk_read': '',
            'disk_write': '',
        }

    total_read_bytes = 0
    total_write_bytes = 0

    for line in content.splitlines():
        for part in line.split():
            if '=' in part:
                key, value = part.split('=', 1)
                if key == 'rbytes':
                    total_read_bytes += int(value)
                elif key == 'wbytes':
                    total_write_bytes += int(value)

    return {
        'disk_available': True,
        'disk_message': '',
        'disk_read': format_bytes(total_read_bytes),
        'disk_write': format_bytes(total_write_bytes),
    }


def get_network_metrics() -> dict[str, str | bool]:
    """Return network I/O metrics for container environments."""
    try:
        content = read_text_file('/proc/net/dev')
    except FileNotFoundError:
        return {
            'network_available': False,
            'network_message': 'This metric is only available when running inside a container.',
            'network_received': '',
            'network_transmitted': '',
        }

    for raw_line in content.splitlines():
        stripped_line = raw_line.strip()
        if stripped_line.startswith('eth0:'):
            _, data = stripped_line.split(':', 1)
            fields = data.split()

            received_bytes = int(fields[0])
            transmitted_bytes = int(fields[8])

            return {
                'network_available': True,
                'network_message': '',
                'network_received': format_bytes(received_bytes),
                'network_transmitted': format_bytes(transmitted_bytes),
            }

    return {
        'network_available': False,
        'network_message': 'No container network interface was found.',
        'network_received': '',
        'network_transmitted': '',
    }


def get_workflow_execution_form(request: HttpRequest) -> WorkflowExecutionConfigForm:
    """Return the singleton Workflow 2 execution settings form."""
    workflow_config = WorkflowExecutionConfig.load()
    if request.method == 'POST' and request.POST.get('form_name') == 'workflow_execution':
        return WorkflowExecutionConfigForm(request.POST, instance=workflow_config)
    return WorkflowExecutionConfigForm(instance=workflow_config)


def get_smtp_email_form(request: HttpRequest) -> SmtpEmailConfigForm:
    """Return the singleton SMTP email settings form."""
    smtp_config = SmtpEmailConfig.load()
    if request.method == 'POST' and request.POST.get('form_name') in {'smtp_email', 'smtp_email_test'}:
        return SmtpEmailConfigForm(request.POST, instance=smtp_config)
    return SmtpEmailConfigForm(instance=smtp_config)


def get_smtp_email_test_form(
    request: HttpRequest,
    smtp_config: SmtpEmailConfig | None = None,
) -> SmtpEmailTestForm:
    """Return the SMTP test email form."""
    smtp_config = smtp_config or SmtpEmailConfig.load()
    if request.method == 'POST' and request.POST.get('form_name') == 'smtp_email_test':
        return SmtpEmailTestForm(request.POST)

    recipient = ''
    request_user = getattr(request, 'user', None)
    if request_user is not None and getattr(request_user, 'is_authenticated', False):
        recipient = getattr(request_user, 'email', '') or ''
    return SmtpEmailTestForm(initial={'recipient': recipient or smtp_config.default_from_email})


def build_workflow_execution_context(
    request: HttpRequest,
    workflow_execution_form: WorkflowExecutionConfigForm | None = None,
) -> dict[str, Any]:
    """Build the workflow execution settings context for the tabbed settings page."""
    workflow_execution_form = workflow_execution_form or get_workflow_execution_form(request)
    workflow_config = workflow_execution_form.instance
    stale_after = int(getattr(workflow_config, 'worker_stale_after_seconds', 30) or 30)
    cutoff = now() - timedelta(seconds=stale_after)
    latest = Workflow2WorkerHeartbeat.objects.order_by('-last_seen').first()
    any_alive = Workflow2WorkerHeartbeat.objects.filter(last_seen__gte=cutoff).exists()

    return {
        'workflow_execution_form': workflow_execution_form,
        'workflow_worker_any_alive': any_alive,
        'workflow_worker_latest_id': getattr(latest, 'worker_id', None),
        'workflow_worker_latest_seen': getattr(latest, 'last_seen', None),
        'workflow_worker_stale_after_seconds': stale_after,
        'workflow_inline_takeover_enabled': str(workflow_config.mode).lower()
        in {
            WorkflowExecutionConfig.Mode.AUTO,
            WorkflowExecutionConfig.Mode.INLINE,
        },
    }


def build_smtp_email_context(
    request: HttpRequest,
    smtp_email_form: SmtpEmailConfigForm | None = None,
    smtp_email_test_form: SmtpEmailTestForm | None = None,
) -> dict[str, Any]:
    """Build the SMTP email settings context for the tabbed settings page."""
    smtp_email_form = smtp_email_form or get_smtp_email_form(request)
    smtp_config = smtp_email_form.instance
    return {
        'smtp_email_form': smtp_email_form,
        'smtp_email_test_form': smtp_email_test_form or get_smtp_email_test_form(request, smtp_config),
        'smtp_email_config': smtp_config,
        'smtp_email_backend': SmtpEmailConfig.SMTP_BACKEND if smtp_config.enabled else SmtpEmailConfig.CONSOLE_BACKEND,
    }


class SettingsFormViewMixin[
    FormType: (LoggingConfigForm | NotificationConfigForm | PrometheusConfigForm | SecurityConfigForm)
](
    PageContextMixin,
    SecurityLevelMixin,
    LoggerMixin,
    FormView[FormType],
):
    """Base mixin for all settings form views."""

    page_category = 'management'
    page_name = 'settings'
    setting_type: str = 'general'

    def get_success_url(self) -> str:
        """Return the URL to redirect to after successful form submission."""
        return f'{reverse_lazy("management:settings")}?tab={self.setting_type}'

    def form_valid(self, form: FormType) -> HttpResponse:
        """Handle valid form submission."""
        form.save()
        messages.success(self.request, _('Your changes were saved successfully.'))
        return super().form_valid(form)

    def form_invalid(self, form: FormType) -> HttpResponse:
        """Handle invalid form submission."""
        messages.error(self.request, _('Error saving the configuration'))
        return super().form_invalid(form)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Build the context dictionary for rendering the page."""
        context = super().get_context_data(**kwargs)
        context['page_category'] = self.page_category
        context['page_name'] = self.page_name
        context['setting_type'] = self.setting_type
        return context


def save_account_security_policy(form: AccountSecurityConfigForm, request: HttpRequest) -> None:
    """Save and audit account security settings in a single transaction."""
    with transaction.atomic():
        config = form.save()
        if form.changed_data:
            record_operational_settings_change(
                target=config,
                actor=request.user,
                action='account_security_policy_updated',
                details={'fields': form.changed_data},
            )


class SettingsTabView(UserPermissionRequiredMixin, TemplateView):
    """Main settings view with tab interface."""

    template_name = 'management/settings.html'
    permission_required = AppPermissions.MANAGE_SYSTEM_CONFIGURATION

    def has_permission(self) -> bool:
        """Allow system administrators and security-only administrators."""
        return super().has_permission() or self.request.user.has_perm(AppPermissions.MANAGE_SECURITY_CONFIGURATION)

    @staticmethod
    def _get_unbound_settings_form(view: FormView[Any]) -> Any:
        """Return a form from a child settings view without binding the current POST data."""
        form_kwargs = view.get_form_kwargs()
        form_kwargs.pop('data', None)
        form_kwargs.pop('files', None)
        return view.get_form_class()(**form_kwargs)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:  # noqa: PLR0915 - aggregates all settings tabs
        """Build the context for the settings page."""
        context = super().get_context_data(**kwargs)
        context['page_category'] = 'management'
        context['page_name'] = 'settings'
        context['active_tab'] = kwargs.get('active_tab', self.request.GET.get('tab', 'ui'))

        security_view = SecuritySettingsView()
        security_view.request = self.request
        security_view.setup(self.request)
        context['security_form'] = self._get_unbound_settings_form(security_view)
        context['notification_configurations_json'] = SecurityConfig.get_settings_preview_json()

        account_security_view = AccountSecuritySettingsView()
        account_security_view.request = self.request
        account_security_view.setup(self.request)
        context['account_security_form'] = self._get_unbound_settings_form(account_security_view)

        logging_view = LoggingSettingsView()
        logging_view.request = self.request
        logging_view.setup(self.request)
        context['logging_form'] = self._get_unbound_settings_form(logging_view)
        context['loglevels'] = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
        current_level_num = logging.getLogger().getEffectiveLevel()
        context['current_loglevel'] = logging.getLevelName(current_level_num)

        notification_view = NotificationSettingsView()
        notification_view.request = self.request
        notification_view.setup(self.request)
        context['notification_form'] = self._get_unbound_settings_form(notification_view)
        context['notification_config'] = NotificationConfig.get()

        metrics_view = MetricsSettingsView()
        metrics_view.request = self.request
        metrics_view.setup(self.request)
        metrics_context = metrics_view.get_context_data()

        context['prometheus_form'] = metrics_context['form']
        context['prometheus_config'] = metrics_context['prometheus_config']
        context['uptime'] = metrics_context['uptime']
        context['started_time'] = metrics_context['started_time']
        context['database_size'] = metrics_context['database_size']
        context['started_time_ts'] = int(APP_STARTED_AT.timestamp())
        for key in (
            'memory_available',
            'memory_message',
            'memory_usage',
            'memory_usage_number',
            'memory_usage_unit',
            'memory_limit',
            'memory_anon',
            'memory_file',
            'memory_kernel',
            'disk_available',
            'disk_message',
            'disk_read',
            'disk_write',
            'network_available',
            'network_message',
            'network_received',
            'network_transmitted',
        ):
            context[key] = metrics_context[key]

        workflow_execution_form = kwargs.get('workflow_execution_form')
        context.update(build_workflow_execution_context(self.request, workflow_execution_form))
        smtp_email_form = kwargs.get('smtp_email_form')
        smtp_email_test_form = kwargs.get('smtp_email_test_form')
        context.update(build_smtp_email_context(self.request, smtp_email_form, smtp_email_test_form))

        mcp_config = McpServerConfig.get()
        context['mcp_config'] = mcp_config
        context['mcp_form'] = kwargs.get('mcp_form') or McpServerConfigForm(instance=mcp_config)
        context['mcp_is_admin'] = is_admin_user(self.request.user)
        context['mcp_endpoint_url'] = mcp_resource_url()
        context['mcp_issuer'] = oauth_issuer()
        context['mcp_token_endpoint'] = token_endpoint()
        context['mcp_protected_resource_metadata_url'] = protected_resource_metadata_url()
        context['mcp_authorization_server_metadata_url'] = authorization_server_metadata_url()
        return context

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Handle inline settings updates from the settings tab page."""
        form_name = request.POST.get('form_name')

        if form_name == 'mcp_server':
            if not is_admin_user(request.user):
                raise PermissionDenied
            return self._post_mcp_server(request)

        if form_name == 'account_security':
            if not request.user.has_perm(AppPermissions.MANAGE_SECURITY_CONFIGURATION):
                raise PermissionDenied
            return self._post_account_security(request)

        if not request.user.has_perm(AppPermissions.MANAGE_SYSTEM_CONFIGURATION):
            raise PermissionDenied

        if form_name == 'smtp_email':
            return self._post_smtp_email(request)

        if form_name == 'smtp_email_test':
            return self._post_smtp_email_test(request)

        if form_name != 'workflow_execution':
            return redirect(reverse_lazy('management:settings'))

        return self._post_workflow_execution(request)

    def _post_mcp_server(self, request: HttpRequest) -> HttpResponse:
        """Persist MCP configuration for an Admin-role user and audit the change."""
        config = McpServerConfig.get()
        before = {'enabled': config.enabled, 'enabled_categories': list(config.enabled_categories)}
        form = McpServerConfigForm(request.POST, instance=config)
        if form.is_valid():
            with transaction.atomic():
                saved = form.save()
                if saved.enabled != before['enabled']:
                    event = 'mcp.server.enabled' if saved.enabled else 'mcp.server.disabled'
                    emit_settings_toggle('mcp', enabled=saved.enabled, actor=request.user)
                else:
                    event = 'mcp.configuration.updated'
                record_mcp_event(
                    event=event,
                    outcome='success',
                    actor=request.user,
                    details={
                        'before': before,
                        'after': {'enabled': saved.enabled, 'enabled_categories': saved.enabled_categories},
                        'actor': request.user.get_username(),
                    },
                )
            messages.success(request, _('MCP server settings saved.'))
            return redirect(f'{reverse_lazy("management:settings")}?tab=mcp')

        messages.error(request, _('Please correct the MCP server settings errors.'))
        context = self.get_context_data(mcp_form=form, active_tab='mcp')
        return self.render_to_response(context)

    def _post_account_security(self, request: HttpRequest) -> HttpResponse:
        """Handle Account Security settings updates."""
        form = AccountSecurityConfigForm(request.POST, instance=AccountSecurityConfig.get())
        if form.is_valid():
            save_account_security_policy(form, request)
            messages.success(request, _('Account security settings saved.'))
            return redirect(f'{reverse_lazy("management:settings")}?tab=account-security')

        messages.error(request, _('Please correct the account security settings errors.'))
        context = self.get_context_data(
            account_security_form=form,
            active_tab='account-security',
        )
        return self.render_to_response(context)

    def _post_smtp_email(self, request: HttpRequest) -> HttpResponse:
        """Handle SMTP settings updates."""
        smtp_email_form = get_smtp_email_form(request)
        if smtp_email_form.is_valid():
            smtp_config = smtp_email_form.save()
            smtp_config.apply_to_django_settings()
            record_operational_settings_change(
                target=smtp_config,
                actor=request.user if request.user.is_authenticated else None,
                action='saved',
                details={'fields': sorted(smtp_email_form.changed_data)},
            )
            messages.success(request, _('SMTP email settings saved.'))
            return redirect(f'{reverse_lazy("management:settings")}?tab=smtp-email')

        messages.error(request, _('Please correct the SMTP email settings errors.'))
        context = self.get_context_data(
            smtp_email_form=smtp_email_form,
            active_tab='smtp-email',
        )
        return self.render_to_response(context)

    def _post_smtp_email_test(self, request: HttpRequest) -> HttpResponse:
        """Send a test email using the SMTP settings currently shown in the form."""
        smtp_email_form = get_smtp_email_form(request)
        smtp_email_test_form = get_smtp_email_test_form(request)

        if not smtp_email_form.is_valid():
            messages.error(request, _('Please correct the SMTP email settings before sending a test email.'))
            context = self.get_context_data(
                smtp_email_form=smtp_email_form,
                smtp_email_test_form=smtp_email_test_form,
                active_tab='smtp-email',
            )
            return self.render_to_response(context)

        smtp_config = smtp_email_form.save(commit=False)

        if not smtp_config.enabled:
            messages.error(request, _('Enable SMTP email delivery before sending a test email.'))
            context = self.get_context_data(
                smtp_email_form=smtp_email_form,
                smtp_email_test_form=smtp_email_test_form,
                active_tab='smtp-email',
            )
            return self.render_to_response(context)

        if not smtp_email_test_form.is_valid():
            messages.error(request, _('Please enter a valid test recipient email address.'))
            context = self.get_context_data(
                smtp_email_form=smtp_email_form,
                smtp_email_test_form=smtp_email_test_form,
                active_tab='smtp-email',
            )
            return self.render_to_response(context)

        recipient = smtp_email_test_form.cleaned_data['recipient']
        try:
            sent_count = smtp_config.send_test_email(recipient)
        except smtplib.SMTPNotSupportedError:
            cleared_post_data = request.POST.copy()
            cleared_post_data['username'] = ''
            cleared_post_data['password'] = ''
            smtp_email_form = SmtpEmailConfigForm(cleared_post_data, instance=SmtpEmailConfig.load())
            messages.error(
                request,
                _(
                    'SMTP test email failed: the server does not support SMTP AUTH. '
                    'Username and password were cleared in the form. Test again, then save if it works.'
                ),
            )
            context = self.get_context_data(
                smtp_email_form=smtp_email_form,
                smtp_email_test_form=smtp_email_test_form,
                active_tab='smtp-email',
            )
            return self.render_to_response(context)
        except (OSError, smtplib.SMTPException, ValueError) as exception:
            messages.error(
                request,
                _('SMTP test email failed: %(error)s') % {'error': str(exception)},
            )
        else:
            if sent_count:
                messages.success(
                    request,
                    _('SMTP test email sent to %(recipient)s.') % {'recipient': recipient},
                )
            else:
                messages.error(request, _('SMTP test email was not accepted by the email backend.'))
        return redirect(f'{reverse_lazy("management:settings")}?tab=smtp-email')

    def _post_workflow_execution(self, request: HttpRequest) -> HttpResponse:
        """Handle inline Workflow 2 execution settings updates from the settings tab page."""
        workflow_execution_form = get_workflow_execution_form(request)
        if workflow_execution_form.is_valid():
            workflow_execution_form.save()
            messages.success(request, _('Workflow execution settings saved.'))
            return redirect(f'{reverse_lazy("management:settings")}?tab=workflow')

        messages.error(request, _('Please correct the workflow execution settings errors.'))
        context = self.get_context_data(
            workflow_execution_form=workflow_execution_form,
            active_tab='workflow',
        )
        return self.render_to_response(context)


class SecuritySettingsView(UserPermissionRequiredMixin, SettingsFormViewMixin[SecurityConfigForm]):
    """View for managing security settings."""

    permission_required = AppPermissions.MANAGE_SECURITY_CONFIGURATION
    template_name = 'management/includes/security_configuration.html'
    form_class = SecurityConfigForm
    setting_type = 'security'
    success_url = reverse_lazy('management:settings', query={'tab': 'security'})

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Open the complete Settings page instead of its security form fragment."""
        del request, args, kwargs
        return redirect(self.success_url)

    def get_form_kwargs(self) -> dict[str, Any]:
        """Get the keyword arguments for instantiating the form."""
        kwargs = super().get_form_kwargs()
        security_config, created = SecurityConfig.objects.get_or_create(pk=1)
        if created:
            security_config.apply_security_settings()
        kwargs['instance'] = security_config
        return kwargs

    def _validate_mode_transition(self, form: SecurityConfigForm, old_conf: SecurityConfig | None) -> bool:
        """Apply preset-only fields and check the proposed policy against existing PKI state."""
        if 'security_mode' not in form.changed_data or old_conf is None:
            return False
        new_mode = form.cleaned_data.get('security_mode')
        if new_mode is None:
            return False
        proposed = form.instance
        defaults = SecurityConfig._MODE_DEFAULTS[str(new_mode)]  # noqa: SLF001
        proposed.allow_self_signed_ca_creation = defaults['allow_self_signed_ca_creation']
        proposed.not_permitted_ecc_curve_oids = list(defaults['not_permitted_ecc_curve_oids'])
        proposed.not_permitted_mldsa_variant_oids = list(defaults['not_permitted_mldsa_variant_oids'])
        proposed.not_permitted_signature_algorithm_oids = list(defaults['not_permitted_signature_algorithm_oids'])
        violations = old_conf.check_mode_transition(proposed)
        if not violations:
            return False
        self._policy_violations = violations
        self._policy_violations_mode_label = str(SecurityConfig.SecurityModeChoices(new_mode).label)
        return True

    def form_valid(self, form: SecurityConfigForm) -> HttpResponse:
        """Handle valid security form submission."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_SECURITY_CONFIGURATION):
            raise PermissionDenied

        self._policy_violations = []
        with security_change(target=form.instance, actor=self.request.user):
            old_conf = SecurityConfig.objects.get(pk=form.instance.pk) if form.instance.pk else None
            if self._validate_mode_transition(form, old_conf):
                return self.form_invalid(form)

            if 'auto_gen_pki' in form.changed_data:
                old_auto = getattr(old_conf, 'auto_gen_pki', None) if old_conf else None
                new_auto = form.cleaned_data.get('auto_gen_pki', None)
                self.logger.info('auto_gen_pki changed: old=%s, new=%s', old_auto, new_auto)

                if old_auto and not new_auto:
                    try:
                        AutoGenPkiFeature.disable()
                    except Exception as exception:
                        self.logger.exception('Failed to disable the auto-generated PKI.')
                        form.add_error(
                            None,
                            _('Could not disable the auto-generated PKI: %(error)s')
                            % {'error': str(exception) or type(exception).__name__},
                        )
                        return self.form_invalid(form)
                    self.logger.info('Auto-generated PKI disabled')

            form.save()
            if form.changed_data:
                emit_security_changed(
                    previous_mode=getattr(old_conf, 'security_mode', None) if old_conf else None,
                    new_mode=getattr(form.instance, 'security_mode', None),
                    changed_fields=list(form.changed_data),
                    actor=self.request.user if self.request.user.is_authenticated else None,
                )

            if 'security_mode' in form.changed_data:
                old_value = getattr(old_conf, 'security_mode', None) if old_conf else None
                new_value = form.cleaned_data.get('security_mode')

                if new_value is None:
                    messages.error(self.request, 'Security mode value is missing.')
                    return redirect(self.success_url)

                old_int = int(old_value) if old_value is not None else 0
                new_int = int(new_value)

                if new_int > old_int:
                    self.sec.reset_settings(new_value)

            messages.success(self.request, _('Your changes were saved successfully.'))
            return redirect(self.get_success_url())

    def form_invalid(self, form: SecurityConfigForm) -> HttpResponse:
        """Handle invalid security form submission."""
        messages.error(self.request, _('Error saving the configuration'))
        self.template_name = 'management/settings.html'
        settings_view = SettingsTabView()
        settings_view.request = self.request
        settings_view.setup(self.request)
        context = settings_view.get_context_data(active_tab='security')
        context['security_form'] = form
        violations = getattr(self, '_policy_violations', None)
        if violations:
            context['policy_violations'] = violations
            context['policy_violations_mode_label'] = getattr(self, '_policy_violations_mode_label', '')

        return self.render_to_response(context)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Build the context dictionary for the security settings page."""
        context = super().get_context_data(**kwargs)
        context['notification_configurations_json'] = SecurityConfig.get_settings_preview_json()
        return context


class LoggingSettingsView(UserPermissionRequiredMixin, SettingsFormViewMixin[LoggingConfigForm]):
    """View for managing logging settings."""

    permission_required = AppPermissions.MANAGE_SYSTEM_CONFIGURATION
    template_name = 'management/includes/log_configuration.html'
    form_class = LoggingConfigForm
    setting_type = 'log'

    def get_initial(self) -> dict[str, Any]:
        """Get initial form data with current log level."""
        initial = super().get_initial()
        current_level_num = logging.getLogger().getEffectiveLevel()
        initial['loglevel'] = logging.getLevelName(current_level_num)
        config = LoggingConfig.objects.first()
        initial['crypto_backend_audit_enabled'] = bool(config and config.crypto_backend_audit_enabled)
        return initial

    def form_valid(self, form: LoggingConfigForm) -> HttpResponse:
        """Handle valid logging form submission."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_SYSTEM_CONFIGURATION):
            raise PermissionDenied

        level = form.cleaned_data['loglevel']
        crypto_backend_audit_enabled = bool(form.cleaned_data.get('crypto_backend_audit_enabled'))
        self.logger.info('Changing log level to: %s', level)

        logger = logging.getLogger()
        logger.setLevel(getattr(logging, level))

        LoggingConfig.objects.update_or_create(
            id=1,
            defaults={
                'log_level': level,
                'crypto_backend_audit_enabled': crypto_backend_audit_enabled,
            },
        )
        record_operational_settings_change(
            target=LoggingConfig.objects.get(id=1),
            actor=self.request.user if self.request.user.is_authenticated else None,
            action='saved',
            details={
                'log_level': level,
                'crypto_backend_audit_enabled': crypto_backend_audit_enabled,
            },
        )

        self.logger.info('Log level successfully changed to: %s', level)
        messages.success(self.request, _('Log level changed to %(level)s') % {'level': level})
        return redirect(self.get_success_url())

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Build the context dictionary for the logging settings page."""
        context = super().get_context_data(**kwargs)
        context['loglevels'] = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
        current_level_num = logging.getLogger().getEffectiveLevel()
        context['current_loglevel'] = logging.getLevelName(current_level_num)
        return context


class NotificationSettingsView(UserPermissionRequiredMixin, SettingsFormViewMixin[NotificationConfigForm]):
    """View for managing notification settings."""

    permission_required = AppPermissions.MANAGE_SYSTEM_CONFIGURATION
    template_name = 'management/includes/notification_configuration.html'
    form_class = NotificationConfigForm
    setting_type = 'notifications'

    def get_form_kwargs(self) -> dict[str, Any]:
        """Get the keyword arguments for instantiating the form."""
        kwargs = super().get_form_kwargs()
        notification_config = NotificationConfig.get()
        kwargs['instance'] = notification_config
        return kwargs

    def form_valid(self, form: NotificationConfigForm) -> HttpResponse:
        """Handle valid notification form submission."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_SYSTEM_CONFIGURATION):
            raise PermissionDenied

        notification_config = form.instance
        was_enabled = NotificationConfig.objects.values_list('enabled', flat=True).get(pk=notification_config.pk)

        form.save()
        notification_config.refresh_from_db()
        cleaned_enabled = notification_config.enabled
        if cleaned_enabled != bool(was_enabled):
            emit_settings_toggle('notifications', enabled=cleaned_enabled, actor=self.request.user)
        record_operational_settings_change(
            target=notification_config,
            actor=self.request.user if self.request.user.is_authenticated else None,
            action='saved',
            details={'enabled': cleaned_enabled, 'changed_fields': sorted(form.changed_data)},
        )

        if cleaned_enabled:
            needs_init = not notification_config.notification_cycle_enabled or not was_enabled

            if needs_init:
                try:
                    notification_config.notification_cycle_enabled = True
                    notification_config.save(update_fields=['notification_cycle_enabled'])

                    call_command('init_notifications')

                    if not was_enabled:
                        messages.success(
                            self.request,
                            _('Notifications enabled and notification cycle initialized.'),
                        )
                    else:
                        messages.success(
                            self.request,
                            _('Notification configuration saved and cycle reinitialized.'),
                        )
                except Exception:
                    self.logger.exception('Error initializing notifications')
                    messages.error(
                        self.request,
                        _('Notifications saved but error initializing notification cycle.'),
                    )
            else:
                messages.success(self.request, _('Notification configuration saved successfully.'))
        else:
            if notification_config.notification_cycle_enabled:
                notification_config.notification_cycle_enabled = False
                notification_config.save(update_fields=['notification_cycle_enabled'])
            messages.success(self.request, _('Notifications disabled successfully.'))

        return redirect(self.get_success_url())

    def form_invalid(self, form: NotificationConfigForm) -> HttpResponse:
        """Handle invalid notification form submission."""
        self.logger.error('Notification form errors: %s', form.errors)
        self.logger.error('Notification form non-field errors: %s', form.non_field_errors())
        messages.error(self.request, _('Error saving notification configuration'))
        return super().form_invalid(form)


class AccountSecuritySettingsView(UserPermissionRequiredMixin, FormView[AccountSecurityConfigForm]):
    """Manage the global account-security policy."""

    template_name = 'management/account_security_settings.html'
    form_class = AccountSecurityConfigForm
    permission_required = AppPermissions.MANAGE_SECURITY_CONFIGURATION
    success_url = reverse_lazy('management:settings-account-security')

    def get_form_kwargs(self) -> dict[str, Any]:
        """Bind the form to the singleton configuration."""
        kwargs = super().get_form_kwargs()
        kwargs['instance'] = AccountSecurityConfig.get()
        return kwargs

    def form_valid(self, form: AccountSecurityConfigForm) -> HttpResponse:
        """Persist a validated policy."""
        save_account_security_policy(form, self.request)
        messages.success(self.request, _('Account security settings saved.'))
        return super().form_valid(form)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Build the context dictionary for the notification settings page."""
        context = super().get_context_data(**kwargs)
        notification_config = NotificationConfig.get()
        context['notification_form'] = context.get('form', self.get_form())
        context['notification_config'] = notification_config
        return context


class MetricsSettingsView(UserPermissionRequiredMixin, SettingsFormViewMixin[PrometheusConfigForm]):
    """View for displaying runtime metrics and managing the Prometheus export toggle."""

    template_name = 'management/includes/metrics_configuration.html'
    form_class = PrometheusConfigForm
    setting_type = 'metrics'
    permission_required = AppPermissions.VIEW_METRICS

    def get_form_kwargs(self) -> dict[str, Any]:
        """Load the singleton PrometheusConfig instance into the form."""
        kwargs = super().get_form_kwargs()
        kwargs['instance'] = PrometheusConfig.get()
        return kwargs

    def form_valid(self, form: PrometheusConfigForm) -> HttpResponse:
        """Save the Prometheus configuration and redirect back to the metrics tab."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_SYSTEM_CONFIGURATION):
            raise PermissionDenied
        was_enabled = bool(PrometheusConfig.get().enabled)
        form.save()
        if bool(form.instance.enabled) != was_enabled:
            emit_settings_toggle('metrics', enabled=form.instance.enabled, actor=self.request.user)
        messages.success(self.request, _('Prometheus configuration saved successfully.'))
        return redirect(self.get_success_url())

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Build the context dictionary for the metrics settings page."""
        context = super().get_context_data(**kwargs)
        context['prometheus_config'] = PrometheusConfig.get()
        context['uptime'] = format_uptime(APP_STARTED_AT)
        context['started_time'] = APP_STARTED_AT
        context['database_size'] = get_database_size()
        context.update(get_memory_metrics())
        context.update(get_disk_metrics())
        context.update(get_network_metrics())
        return context


class ChangeLogLevelView(View):
    """Deprecated view for changing the logging level."""

    def post(self, request: HttpRequest) -> HttpResponse:
        """Handle POST requests to change the logging level."""
        if not request.user.has_perm(AppPermissions.MANAGE_SYSTEM_CONFIGURATION):
            raise PermissionDenied
        form = LoggingConfigForm(request.POST)
        if not form.is_valid():
            normalized_data = request.POST.copy()
            normalized_data['loglevel'] = (normalized_data.get('loglevel') or '').upper()
            form = LoggingConfigForm(normalized_data)

        if form.is_valid():
            form.save()
            record_operational_settings_change(
                target=LoggingConfig.objects.get(id=1),
                actor=request.user if request.user.is_authenticated else None,
                action='saved',
                details={'changed_fields': sorted(form.changed_data)},
            )
            messages.success(request, _('Log level updated successfully.'))
        else:
            messages.error(request, _('Invalid log level.'))

        return redirect(reverse_lazy('management:settings') + '?tab=log')
