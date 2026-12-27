# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only device issuance and certificate paths."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.contrib.auth.decorators import permission_required
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.vary import vary_on_headers
from django.views.generic import DetailView

from devices.models import DeviceModel
from pki.models import CertificateModel, IssuedCredentialModel
from pki.models.credential import CertificateChainOrderModel, CredentialModel
from pki.models.issued_credential import RemoteIssuedCredentialModel
from pki.services.certificate_health import classify_certificate
from pki.views.certificates import CertificateViewPermissionMixin
from trustpoint.settings import UIConfig
from users.permissions import AppPermissions as Perm

from .topology import PREVIEW_LIMIT, PREVIEW_SIZE
from .topology_health import REMOTE_RA_TYPES, attach_paths, credential_cards, path_members, presentation

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from django.http import HttpRequest, HttpResponse


@permission_required(Perm.MANAGE_DEVICES, raise_exception=True)
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def issuance(request: HttpRequest, device_id: int, pk: int) -> HttpResponse:
    """Resolve the issuance through its device, using the same local or remote source as the card."""
    device = get_object_or_404(DeviceModel.objects.only('common_name', 'domain_id', 'device_type'), pk=device_id)
    now = timezone.now()
    cards = credential_cards([device_id], now).get(device_id, [])
    card = next((item for item in cards if item['pk'] == pk), None)
    if card is None:
        raise Http404
    attach_paths([card], now)
    lifecycle = 'devices:devices_certificate_lifecycle_management'
    if device.device_type == DeviceModel.DeviceType.OPC_UA_GDS_PUSH:
        lifecycle = 'devices:opc_ua_gds_push_certificate_lifecycle_management'
    kind = card['issued_credential_type']
    page_key = 'page' if kind == IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL else 'page-a'
    preceding = sum(item['issued_credential_type'] == kind and item['pk'] < pk for item in cards)
    table = reverse(
        lifecycle,
        kwargs={'pk': device_id},
        query={'sort': 'id', page_key: preceding // UIConfig.paginate_by + 1},
        fragment=f'issuance-{pk}',
    )
    return render(
        request,
        'home/topology/issuance.html',
        {'card': card, 'device': device, 'topology_table': table},
    )


def _visible_credentials(request: HttpRequest) -> QuerySet[CredentialModel]:
    """Require the owning inventory permission independently of certificate inventory access."""
    allowed = Q(pk__in=[])
    if request.user.has_perm(Perm.MANAGE_CAS):
        allowed |= Q(issuing_ca__isnull=False)
    if request.user.has_perm(Perm.MANAGE_DEVICES):
        kinds = RemoteIssuedCredentialModel.RemoteIssuedCredentialType
        allowed |= Q(issued_credential__device__isnull=False) & ~Q(
            issued_credential__device__domain__issuing_ca__ca_type__in=REMOTE_RA_TYPES
        )
        allowed |= Q(
            remote_issued_credential__device__domain__issuing_ca__ca_type__in=REMOTE_RA_TYPES,
            remote_issued_credential__issued_credential_type__in=[kinds.DOMAIN_CREDENTIAL, kinds.RA_DEVICE],
        )
    return CredentialModel.objects.filter(allowed)


@method_decorator(vary_on_headers('X-Topology-Check', 'X-Topology-Read'), name='dispatch')
class CertificateTopology(CertificateViewPermissionMixin, DetailView[CertificateModel]):
    """Show the selected certificate in one verified recorded path, plus other visible paths."""

    model = CertificateModel
    template_name = 'home/topology/certificate.html'
    context_object_name = 'cert'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Restrict the origin and count uses by distinct credential and primary pairs."""
        context = super().get_context_data(**kwargs)
        now = timezone.now()
        cert = self.object
        health = classify_certificate(
            not_valid_before=cert.not_valid_before,
            not_valid_after=cert.not_valid_after,
            revoked=hasattr(cert, 'revoked_certificate'),
            as_of=now,
        )
        _, severity, label = presentation(health)
        context.update(
            severity=severity, status=label, topology_table=reverse('pki:certificate-record', args=[cert.pk])
        )
        credentials = _visible_credentials(self.request)
        paths = CertificateChainOrderModel.objects.filter(credential__in=credentials)
        uses = paths.filter(certificate=cert)
        if 'credential' in self.kwargs:
            credential, primary = self.kwargs['credential'], self.kwargs['primary']
            origin = paths.filter(credential_id=credential, primary_certificate_id=primary)
            members = path_members(origin, now).get((credential, primary), [])
            if cert.pk == primary:
                if not members and not credentials.filter(pk=credential, certificate_id=primary).exists():
                    raise Http404
            elif not any(member['pk'] == cert.pk for member in members):
                raise Http404
            context.update(credential=credential, primary=primary, members=members)
            uses = uses.exclude(credential_id=credential, primary_certificate_id=primary)
            if self.request.user.has_perm(Perm.MANAGE_DEVICES):
                context.update(_device_origin(credentials, credential, primary))
        context.update(self._other_uses(uses))
        return context

    def _other_uses(self, uses: QuerySet[CertificateChainOrderModel]) -> dict[str, Any]:
        """Disclose only the permitted pairs and retrieve their member positions in one batch."""
        pairs = (
            uses.order_by('credential_id', 'primary_certificate_id')
            .values_list('credential_id', 'primary_certificate_id')
            .distinct()
        )
        count = pairs.count()
        dense = count > PREVIEW_LIMIT
        expanded = self.request.GET.get('show') == 'all'
        visible = list(pairs[:PREVIEW_SIZE] if dense and not expanded else pairs)
        rows = CertificateChainOrderModel.objects.filter(
            credential_id__in=[c for c, p in visible], primary_certificate_id__in=[p for c, p in visible]
        )
        paths: dict[tuple[int, int], list[int]] = {}
        for credential, primary, member in rows.order_by('order').values_list(
            'credential_id', 'primary_certificate_id', 'certificate_id'
        ):
            paths.setdefault((credential, primary), []).append(member)
        others = []
        for pair in visible:
            members = paths.get(pair, [])
            positions = [i for i, member in enumerate(members, 1) if member == self.object.pk]
            others.append((pair[0], pair[1], positions, len(members)))
        return {'uses': others, 'matches': count, 'dense': dense, 'expanded': expanded}


def _device_origin(credentials: QuerySet[CredentialModel], credential: int, primary: int) -> dict[str, Any]:
    """Link a current primary to its device issuance without treating historical paths as current."""
    for relation in ('issued_credential', 'remote_issued_credential'):
        row = (
            credentials.filter(pk=credential, certificate_id=primary)
            .values_list(relation + '__device_id', relation + '__device__common_name', relation + '__pk')
            .first()
        )
        if row and row[0]:
            device = DeviceModel.objects.only('common_name', 'domain_id').get(pk=row[0])
            return {'device_id': row[0], 'device_name': row[1], 'issuance_id': row[2], 'origin_device': device}
    return {}
