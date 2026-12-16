# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Service account management views."""

from __future__ import annotations

from typing import TYPE_CHECKING

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required, permission_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.sessions.backends.db import SessionStore
from django.contrib.sessions.models import Session
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST
from django.views.generic import CreateView, DeleteView, DetailView, ListView

from trustpoint.views.base import UserPermissionRequiredMixin
from users.form import ServiceAccountCreateForm
from users.models import ServiceAccountCredential, TrustpointUser, record_service_account_event
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from typing import Any

    from django.db.models import QuerySet
    from django.http import HttpRequest, HttpResponse


def _credential_disclosure(
    request: HttpRequest,
    account: TrustpointUser,
    client_id: str,
    secret: str,
) -> str:
    """Issue a short-lived, browser-bound disclosure independent of other tabs."""
    disclosure = SessionStore()
    disclosure.set_expiry(300)
    disclosure['service_account_disclosure'] = {
        'owner_pk': request.user.pk,
        'browser_session': request.session.session_key,
        'account_pk': account.pk,
        'client_id': client_id,
        'secret': secret,
    }
    disclosure.save()
    return f'{reverse("management:service_account_created")}?disclosure={disclosure.session_key}'


class ServiceAccountListView(UserPermissionRequiredMixin, LoginRequiredMixin, ListView[TrustpointUser]):
    """List all service accounts."""

    model = TrustpointUser
    template_name = 'management/service_accounts/service_account_list.html'
    context_object_name = 'service_accounts'
    paginate_by = 50
    permission_required = AppPermissions.MANAGE_SERVICE_ACCOUNTS

    def get_queryset(self) -> QuerySet[TrustpointUser]:
        """Return only service accounts."""
        return (
            TrustpointUser.objects.filter(account_type=TrustpointUser.AccountType.SERVICE)
            .select_related('role', 'organization')
            .prefetch_related('service_credentials')
            .order_by('-date_joined')
        )

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add page context."""
        context = super().get_context_data(**kwargs)
        context['page_category'] = 'management'
        context['page_name'] = 'service_accounts'
        return context


class ServiceAccountDetailView(UserPermissionRequiredMixin, LoginRequiredMixin, DetailView[TrustpointUser]):
    """View service account details and credentials."""

    model = TrustpointUser
    template_name = 'management/service_accounts/service_account_detail.html'
    context_object_name = 'service_account'
    permission_required = AppPermissions.MANAGE_SERVICE_ACCOUNTS

    def get_queryset(self) -> QuerySet[TrustpointUser]:
        """Return only service accounts."""
        return TrustpointUser.objects.filter(account_type=TrustpointUser.AccountType.SERVICE).prefetch_related(
            'service_credentials'
        )

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add credentials and page context."""
        context = super().get_context_data(**kwargs)
        context['credentials'] = self.object.service_credentials.all().order_by('-created_at')
        context['page_category'] = 'management'
        context['page_name'] = 'service_accounts'
        return context


class ServiceAccountCreateView(UserPermissionRequiredMixin, CreateView[TrustpointUser, ServiceAccountCreateForm]):
    """Create a new service account with API credentials."""

    model = TrustpointUser
    template_name = 'management/service_accounts/service_account_create.html'
    form_class = ServiceAccountCreateForm
    permission_required = AppPermissions.MANAGE_SERVICE_ACCOUNTS

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add page context."""
        context = super().get_context_data(**kwargs)
        context['page_category'] = 'management'
        context['page_name'] = 'service_accounts'
        return context

    @transaction.atomic
    def form_valid(self, form: Any) -> HttpResponse:
        """Create service account and generate API credentials."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_SERVICE_ACCOUNTS):
            raise PermissionDenied
        # Create the service account
        service_account = form.save(commit=False)
        service_account.account_type = TrustpointUser.AccountType.SERVICE
        service_account.set_unusable_password()
        service_account.save()

        credential, secret = ServiceAccountCredential.issue(service_account, actor=self.request.user)
        client_id = credential.client_id
        record_service_account_event(
            service_account,
            'SERVICE_ACCOUNT_CREATED',
            self.request.user,
            details={'role': service_account.role.name},
        )

        messages.success(self.request, f'Service account "{service_account.username}" created successfully!')
        return redirect(_credential_disclosure(self.request, service_account, client_id, secret))

    def get_success_url(self) -> str:
        """Redirect to credential display page."""
        return reverse('management:service_account_created')


@never_cache
@login_required
@permission_required(AppPermissions.MANAGE_SERVICE_ACCOUNTS, raise_exception=True)
def service_account_created_view(request: HttpRequest) -> HttpResponse:
    """Display newly created service account credentials (one-time view)."""
    credentials = None
    disclosure_key = request.GET.get('disclosure', '')
    if disclosure_key:
        with transaction.atomic():
            disclosure = (
                Session.objects.select_for_update()
                .filter(
                    session_key=disclosure_key,
                    expire_date__gt=timezone.now(),
                )
                .first()
            )
            if disclosure is not None:
                payload = disclosure.get_decoded().get('service_account_disclosure')
                if (
                    isinstance(payload, dict)
                    and payload.get('owner_pk') == request.user.pk
                    and payload.get('browser_session') == request.session.session_key
                ):
                    disclosure.delete()
                    credentials = payload
    else:
        credentials = request.session.pop('new_service_account', None)
        if credentials:
            credentials['account_pk'] = credentials['pk']

    if not credentials:
        messages.warning(request, 'No new service account credentials to display.')
        return redirect(reverse('management:service_account_list'))

    # Get the service account object
    service_account = get_object_or_404(TrustpointUser, pk=credentials['account_pk'])

    return render(
        request,
        'management/service_accounts/service_account_created.html',
        {
            'service_account': service_account,
            'client_id': credentials['client_id'],
            'secret': credentials['secret'],
            'page_category': 'management',
            'page_name': 'service_accounts',
        },
    )


@login_required
@permission_required(AppPermissions.MANAGE_SERVICE_ACCOUNTS, raise_exception=True)
def revoke_credential_view(request: HttpRequest, pk: int) -> HttpResponse:
    """Revoke a service account credential."""
    credential = get_object_or_404(ServiceAccountCredential, pk=pk)

    if request.method == 'POST':
        credential.revoke(actor=request.user)

        messages.success(request, f'Credential {credential.client_id} has been revoked.')
        return redirect(reverse('management:service_account_detail', kwargs={'pk': credential.service_account.pk}))

    return render(
        request,
        'management/service_accounts/revoke_credential_confirm.html',
        {
            'credential': credential,
            'page_category': 'management',
            'page_name': 'service_accounts',
        },
    )


@login_required
@permission_required(AppPermissions.MANAGE_SERVICE_ACCOUNTS, raise_exception=True)
@require_POST
@transaction.atomic
def generate_credential_view(request: HttpRequest, pk: int) -> HttpResponse:
    """Generate a new credential for an existing service account."""
    service_account = get_object_or_404(
        TrustpointUser.objects.filter(account_type=TrustpointUser.AccountType.SERVICE), pk=pk
    )

    # Generate new API credentials
    credential, secret = ServiceAccountCredential.issue(
        service_account,
        description=f'Additional API key for {service_account.username}',
        actor=request.user,
    )
    client_id = credential.client_id

    messages.success(request, f'New credential generated for service account "{service_account.username}"!')
    return redirect(_credential_disclosure(request, service_account, client_id, secret))


class ServiceAccountDeleteView(UserPermissionRequiredMixin, LoginRequiredMixin, DeleteView[TrustpointUser, forms.Form]):
    """Delete a service account."""

    model = TrustpointUser
    template_name = 'management/service_accounts/delete_service_account_confirm.html'
    success_url = reverse_lazy('management:service_account_list')
    context_object_name = 'service_account'
    permission_required = AppPermissions.MANAGE_SERVICE_ACCOUNTS

    def get_queryset(self) -> QuerySet[TrustpointUser]:
        """Return only service accounts."""
        return TrustpointUser.objects.filter(account_type=TrustpointUser.AccountType.SERVICE)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add page context."""
        context = super().get_context_data(**kwargs)
        context['page_category'] = 'management'
        context['page_name'] = 'service_accounts'
        return context

    def form_valid(self, form: Any) -> HttpResponse:
        """Delete the service account and show success message."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_SERVICE_ACCOUNTS):
            raise PermissionDenied
        self.object = self.get_object()
        username = self.object.username

        record_service_account_event(self.object, 'SERVICE_ACCOUNT_DELETED', self.request.user)
        messages.success(self.request, f'Service account "{username}" deleted successfully.')
        return super().form_valid(form)
