# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Bind the existing creation workflows to a permitted topology parent."""

from __future__ import annotations

from http import HTTPStatus
from typing import TYPE_CHECKING, Any

from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import Http404, HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils.translation import gettext as _

from devices.forms import (
    AgentOnboardingCreateForm,
    NoOnboardingCreateForm,
    OnboardingCreateForm,
    OpcUaGdsPushCreateForm,
)
from devices.models import DeviceModel
from devices.views.agents import create_one_to_one_agent
from devices.views.device_create import DeviceCreateView
from pki.views.domains import DomainCreateView
from trustpoint.views.base import UserPermissionRequiredMixin
from users.models import TrustpointUser
from users.permissions import AppPermissions as Perm

if TYPE_CHECKING:
    from django.forms.models import BaseModelForm
    from django.http import HttpResponse

    from pki.models import DomainModel


def _errors(form: forms.BaseForm) -> JsonResponse:
    """Return messages only so entered values remain in the original form."""
    return JsonResponse({'fields': form.errors.get_json_data()}, status=HTTPStatus.UNPROCESSABLE_ENTITY)


class CreateDomain(UserPermissionRequiredMixin, DomainCreateView):
    """Offer exactly the active CA selected in the issuing topology."""

    permission_required = Perm.MANAGE_DOMAINS
    template_name = 'home/topology/create.html'

    def get_form(self, _form_class: Any = None) -> Any:
        """Reuse the original eligible-issuer queryset on GET and POST."""
        if not self.request.user.has_perm(Perm.MANAGE_CAS):
            raise PermissionDenied
        form = super().get_form(_form_class)
        field = form.fields['issuing_ca']
        field.queryset = field.queryset.filter(pk=self.kwargs['pk'])
        parent = get_object_or_404(field.queryset)
        field.disabled = True
        form.initial['issuing_ca'] = parent.pk
        self.extra_context = {'heading': _('Add domain'), 'cancel': reverse('home:authority', args=[parent.pk])}
        return form

    def form_valid(self, form: BaseModelForm[DomainModel]) -> HttpResponse:
        """Keep the original audited save and return the new identity to the canvas."""
        response = super().form_valid(form)
        if self.request.headers.get('X-Topology-Panel') and self.object:
            return JsonResponse({'created': self.object.pk}, status=HTTPStatus.CREATED)
        return response

    def form_invalid(self, form: BaseModelForm[DomainModel]) -> HttpResponse:
        """Keep the standalone form usable without scripting."""
        if self.request.headers.get('X-Topology-Panel'):
            return _errors(form)
        return super().form_invalid(form)

    def get_success_url(self) -> str:
        """Return to the issuing CA after standalone submission."""
        if self.object is None:
            raise Http404
        return reverse('home:authority', args=[self.kwargs['pk']], query={'focus': self.object.pk})


class CreateDevice(DeviceCreateView):
    """Use the selected domain for all three existing setup methods."""

    page_name = 'devices'
    template_name = 'home/topology/create.html'
    object: DeviceModel

    def get_form_class(self) -> type[forms.Form]:
        """Only offer setup methods supported by the device creation flow."""
        methods = {
            'onboarding': OnboardingCreateForm,
            'manual': NoOnboardingCreateForm,
            'gds': OpcUaGdsPushCreateForm,
            'agent': AgentOnboardingCreateForm,
        }
        method = methods.get(self.kwargs['method'])
        if method is None:
            raise Http404
        return method

    def get_form(self, form_class: type[forms.Form] | None = None) -> forms.Form:
        """Apply the active-domain constraint again at submission time."""
        if not self.request.user.has_perm(Perm.MANAGE_DOMAINS):
            raise PermissionDenied
        form = super().get_form(form_class)
        field = form.fields['domain']
        if not isinstance(field, forms.ModelChoiceField) or field.queryset is None:
            raise Http404
        field.queryset = field.queryset.filter(pk=self.kwargs['pk'])
        parent = get_object_or_404(field.queryset)
        field.disabled = field.required = True
        form.initial['domain'] = parent.pk
        self.extra_context = {
            'heading': _('Add device'),
            'device_form': True,
            'cancel': reverse('home:domain', args=[parent.pk]),
        }
        return form

    def _save_and_audit(self, form: forms.Form, device_type: DeviceModel.DeviceType) -> bool:
        """Persist an agent with its linked agent record, otherwise reuse device creation."""
        if not isinstance(form, AgentOnboardingCreateForm):
            return super()._save_and_audit(form, device_type)
        actor = self.request.user if isinstance(self.request.user, TrustpointUser) else None
        form.actor = actor  # type: ignore[attr-defined]
        try:
            self.object = create_one_to_one_agent(form, actor)
        except (ValidationError, ValueError) as exc:
            form.add_error(None, exc if isinstance(exc, ValidationError) else str(exc))
            return False
        return True

    def form_valid(self, form: forms.Form) -> HttpResponse:
        """Save through the standard device creation transaction and audit log."""
        kind = (
            DeviceModel.DeviceType.AGENT_ONE_TO_ONE
            if isinstance(form, AgentOnboardingCreateForm)
            else DeviceModel.DeviceType.OPC_UA_GDS_PUSH
            if isinstance(form, OpcUaGdsPushCreateForm)
            else DeviceModel.DeviceType.GENERIC_DEVICE
        )
        if not self._save_and_audit(form, kind):
            return self.form_invalid(form)
        messages.success(self.request, _('Added device %(name)s') % {'name': self.object.common_name})
        if self.request.headers.get('X-Topology-Panel'):
            return JsonResponse({'created': self.object.pk}, status=HTTPStatus.CREATED)
        return HttpResponseRedirect(reverse('home:domain', args=[self.kwargs['pk']], query={'focus': self.object.pk}))

    def form_invalid(self, form: forms.Form) -> HttpResponse:
        """Preserve selected protocols and secret inputs in the live panel."""
        if self.request.headers.get('X-Topology-Panel'):
            return _errors(form)
        return super().form_invalid(form)
