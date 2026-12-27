# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Shortcut views for revoking every active certificate in a topology scope."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal, cast

from django.contrib import messages
from django.contrib.auth.decorators import permission_required
from django.db import transaction
from django.db.models import Exists, OuterRef, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import ngettext
from django.views.decorators.http import require_http_methods
from django.views.decorators.vary import vary_on_headers

from devices.forms import RevokeIssuedCredentialForm
from devices.models import DeviceModel
from home.filters import parse_pk
from management.models import AuditLog
from pki.models import CaModel, DomainModel, IssuedCredentialModel, RemoteIssuedCredentialModel
from pki.models.credential import PrimaryCredentialCertificate
from pki.services.revocation import revoke_primary_certificate
from users.permissions import AppPermissions as Perm

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from django.http import HttpRequest, HttpResponse

ScopeKind = Literal['device', 'domain', 'ca']


def _resolve_scope(request: HttpRequest) -> tuple[ScopeKind, DeviceModel | DomainModel | CaModel]:
    kind = request.GET.get('scope') or request.POST.get('scope') or ''
    raw_pk = request.GET.get('pk') or request.POST.get('pk') or ''
    pk = parse_pk(raw_pk)
    if pk is None:
        raise Http404
    if kind == 'device':
        return 'device', get_object_or_404(DeviceModel.objects.only('pk', 'common_name'), pk=pk)
    if kind == 'domain':
        return 'domain', get_object_or_404(DomainModel.objects.only('pk', 'unique_name'), pk=pk)
    if kind == 'ca':
        return 'ca', get_object_or_404(CaModel.objects.only('pk', 'unique_name'), pk=pk)
    raise Http404


def _scope_name(scope: DeviceModel | DomainModel | CaModel) -> str:
    if isinstance(scope, DeviceModel):
        return scope.common_name
    return scope.unique_name


def _return_url(kind: ScopeKind, scope: DeviceModel | DomainModel | CaModel) -> str:
    route = {'device': 'home:device', 'domain': 'home:domain', 'ca': 'home:authority'}[kind]
    return reverse(route, args=[scope.pk])


def _active_credentials(scope: DeviceModel | DomainModel) -> QuerySet[IssuedCredentialModel]:
    now = timezone.now()
    members = PrimaryCredentialCertificate.objects.filter(credential_id=OuterRef('credential_id'))
    active = members.filter(certificate__revoked_certificate__isnull=True, certificate__not_valid_after__gt=now)
    # Match the revocation service's primary fallback for legacy credentials without members.
    queryset = IssuedCredentialModel.objects.filter(
        Exists(active)
        | (
            ~Exists(members)
            & Q(
                credential__certificate__revoked_certificate__isnull=True,
                credential__certificate__not_valid_after__gt=now,
            )
        )
    ).select_related('device', 'domain', 'credential')
    if isinstance(scope, DeviceModel):
        return queryset.filter(device=scope)
    return queryset.filter(Q(domain=scope) | Q(device__domain=scope)).distinct()


def _remote_credential_count(scope: DeviceModel | DomainModel) -> int:
    now = timezone.now()
    queryset = RemoteIssuedCredentialModel.objects.filter(
        credential__certificate__revoked_certificate__isnull=True,
        credential__certificate__not_valid_after__gte=now,
    )
    if isinstance(scope, DeviceModel):
        return queryset.filter(device=scope).count()
    return queryset.filter(Q(domain=scope) | Q(device__domain=scope)).distinct().count()


def _active_certificate_count(ca: CaModel) -> int:
    return (
        ca.get_issued_certificates()
        .filter(
            revoked_certificate__isnull=True,
            not_valid_after__gte=timezone.now(),
        )
        .count()
    )


def _revoke_device_or_domain(
    scope: DeviceModel | DomainModel,
    *,
    reason: str,
    actor: Any,
) -> int:
    revoked = 0
    for credential in _active_credentials(scope):
        success, _message = revoke_primary_certificate(credential.pk, reason)
        if not success:
            continue
        revoked += 1
        device_name = credential.device.common_name if credential.device else 'unknown'
        domain_name = credential.domain.unique_name if credential.domain else 'unknown'
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.CREDENTIAL_REVOKED,
            target=credential.device,
            target_display=(f'Device: {device_name} | Domain: {domain_name} | Credential: {credential.common_name}'),
            actor=actor,
            details={'revocation_reason': reason, 'scope': 'topology'},
        )
    return revoked


def _revoke_ca(ca: CaModel, *, reason: str, actor: Any) -> int:
    count = _active_certificate_count(ca)
    if count == 0:
        return 0
    ca.revoke_all_issued_certificates(reason=reason)
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.CREDENTIAL_REVOKED,
        target=ca,
        target_display=f'CA: {ca.unique_name}',
        actor=actor,
        details={'revocation_reason': reason, 'scope': 'ca', 'revoked_certificates': count},
    )
    return count


@permission_required(Perm.REVOKE_CERTIFICATES, raise_exception=True)
@require_http_methods(['GET', 'POST'])
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def revoke_scope(request: HttpRequest) -> HttpResponse:
    """Confirm and revoke all active certificates in a device, domain, or CA scope."""
    kind, scope = _resolve_scope(request)
    form = RevokeIssuedCredentialForm(request.POST if request.method == 'POST' else None)
    back_url = _return_url(kind, scope)

    if request.method == 'POST' and form.is_valid():
        reason = form.cleaned_data['revocation_reason']
        actor = request.user if request.user.is_authenticated else None
        with transaction.atomic():
            if kind == 'ca':
                count = _revoke_ca(cast('CaModel', scope), reason=reason, actor=actor)
                message = ngettext(
                    'Successfully revoked one active certificate.',
                    'Successfully revoked %(count)d active certificates.',
                    count,
                ) % {'count': count}
            else:
                target = cast('DeviceModel | DomainModel', scope)
                count = _revoke_device_or_domain(target, reason=reason, actor=actor)
                message = ngettext(
                    'Successfully revoked one active credential.',
                    'Successfully revoked %(count)d active credentials.',
                    count,
                ) % {'count': count}
        if count > 0:
            messages.success(request, message)
        else:
            messages.error(request, _('No credentials were revoked.'))
        return redirect(back_url)

    remote_message = ''
    if kind == 'ca':
        count = _active_certificate_count(cast('CaModel', scope))
        count_label = _('Active certificates')
    else:
        target = cast('DeviceModel | DomainModel', scope)
        count = _active_credentials(target).count()
        count_label = _('Active credentials')
        remote_count = _remote_credential_count(target)
        if remote_count == 1:
            remote_message = _('One remote RA credential is managed by its remote CA and will not be revoked.')
        elif remote_count > 1:
            remote_message = _(
                '%(count)d remote RA credentials are managed by their remote CA and will not be revoked.'
            ) % {'count': remote_count}

    return render(
        request,
        'home/topology/revoke_scope.html',
        {
            'kind': kind,
            'scope': scope,
            'scope_name': _scope_name(scope),
            'back_url': back_url,
            'form': form,
            'count': count,
            'count_label': count_label,
            'remote_message': remote_message,
        },
    )
