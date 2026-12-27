# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for 1-to-1 agent devices, listed inside the topology device inventory."""

import uuid
from datetime import timedelta
from typing import Any

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.http import HttpResponse
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.views.generic import RedirectView
from django.views.generic.edit import FormView

from agents.models import (
    AgentAssignedProfile,
    AgentProfileDefinition,
    TrustpointAgent,
)
from devices.forms import (
    AgentOnboardingCreateForm,
)
from devices.models import (
    DeviceModel,
)
from management.models.audit_log import AuditLog
from trustpoint.page_context import (
    DEVICES_PAGE_AGENTS_SUBCATEGORY,
    DEVICES_PAGE_CATEGORY,
    PageContextMixin,
)
from trustpoint.views.base import UserPermissionRequiredMixin
from users.models import TrustpointUser
from users.permissions import AppPermissions


def create_one_to_one_agent(form: AgentOnboardingCreateForm, actor: TrustpointUser | None) -> DeviceModel:
    """Persist a 1-to-1 agent device, its agent record and default profile assignment."""
    with transaction.atomic():
        device = form.save(device_type=DeviceModel.DeviceType.AGENT_ONE_TO_ONE)
        agent_uuid = uuid.uuid4().hex.upper()
        agent_os_path = form.cleaned_data.get('agent_os_path', '/etc/trustpoint')
        agent = TrustpointAgent.objects.create(
            name=device.common_name,
            agent_id=agent_uuid,
            device=device,
            os_path=agent_os_path,
        )
        default_wf = AgentProfileDefinition.objects.filter(name='Domain Credential Update', is_active=True).first()
        if default_wf is not None:
            AgentAssignedProfile.objects.get_or_create(
                agent=agent,
                workflow_definition=default_wf,
                defaults={
                    'renewal_threshold_days': 30,
                    'next_certificate_update_scheduled': timezone.now() + timedelta(days=1),
                },
            )
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.DEVICE_ADDED,
            target=device,
            target_display=f'Device: {device.common_name}',
            actor=actor,
        )
    return device


class AgentTableView(UserPermissionRequiredMixin, RedirectView):
    """Redirect the legacy agent list to the filtered topology device inventory."""

    permission_required = AppPermissions.MANAGE_DEVICES
    permanent = False

    def get_redirect_url(self, *_args: Any, **_kwargs: Any) -> str:
        """Open the integrated device inventory filtered to 1-to-1 agents."""
        return f'{reverse("home:devices")}?type={DeviceModel.DeviceType.AGENT_ONE_TO_ONE.value}'


class AgentCreateOneToOneOnboardingView(
    UserPermissionRequiredMixin, PageContextMixin, FormView[AgentOnboardingCreateForm]
):
    """Create a new 1-to-1 agent device using the standard onboarding form."""

    permission_required = AppPermissions.MANAGE_DEVICES
    http_method_names = ('get', 'post')
    form_class = AgentOnboardingCreateForm
    template_name = 'devices/create.html'

    page_category = DEVICES_PAGE_CATEGORY
    page_name = DEVICES_PAGE_AGENTS_SUBCATEGORY

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add cancel URL and 1-to-1 flag to context."""
        context = super().get_context_data(**kwargs)
        context['cancel_create_url'] = f'{DEVICES_PAGE_CATEGORY}:{DEVICES_PAGE_AGENTS_SUBCATEGORY}'
        context['is_one_to_one_agent'] = True
        return context

    def form_valid(self, form: AgentOnboardingCreateForm) -> HttpResponse:
        """Save the form as an AGENT_ONE_TO_ONE device."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_DEVICES):
            raise PermissionDenied
        actor = self.request.user if isinstance(self.request.user, TrustpointUser) else None
        form.actor = actor  # type: ignore[attr-defined]
        try:
            self.object = create_one_to_one_agent(form, actor)
        except (ValidationError, ValueError) as exc:
            form.add_error(None, exc if isinstance(exc, ValidationError) else str(exc))
            return self.form_invalid(form)

        return super().form_valid(form)

    def get_success_url(self) -> str:
        """Return the agents list URL after successfully creating a 1-to-1 agent device."""
        return str(reverse_lazy(f'{DEVICES_PAGE_CATEGORY}:{DEVICES_PAGE_AGENTS_SUBCATEGORY}'))
