# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Summaries of the permitted records in a topology snapshot."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

from django.db.models import Count, F, OuterRef, Subquery
from django.utils.translation import gettext as _

from devices.models import DeviceModel
from pki.models import CaModel
from pki.models.crl import CrlModel
from pki.services.certificate_health import classify_certificate
from users.permissions import AppPermissions as Perm

from .topology_health import DeviceState as State
from .topology_health import presentation, with_device_state

if TYPE_CHECKING:
    from collections.abc import Iterable
    from datetime import datetime

    from django.db.models import QuerySet
    from django.http import HttpRequest

    from pki.models import DomainModel


@dataclass(frozen=True)
class AuthoritySummary:
    """Keep local revocation publishing separate from certificate validity."""

    state: State
    certificate: str
    crl: str
    expires: datetime | None
    role: int


@dataclass(frozen=True)
class DomainSummary:
    """Issuer and membership evidence, restricted independently."""

    state: State
    issuer: State | None
    devices: dict[State, int]
    issuer_certificate: str | None = None
    issuer_crl: str | None = None
    issuer_notification_url: str | None = None
    issuer_notification_count: int = 0


def breakdown(states: Iterable[State]) -> dict[State, int]:
    """Show every represented category in severity order."""
    return dict(sorted(Counter(states).items()))


def _crl_state(ca: CaModel, issued: datetime | None, due: datetime | None, now: datetime) -> tuple[State, str]:
    if issued is None:
        if ca.is_active and ca.crl_cycle_enabled:
            return State.WARNING, _('Missing active CRL')
        return State.ACTIVE, _('No active CRL')
    if due is not None and due <= now:
        return State.CRITICAL, _('Expired')
    if issued > now:
        return State.WARNING, _('Future dated')
    if due is None:
        return State.NEUTRAL, _('Next update unknown')
    return State.ACTIVE, _('Current')


def authority_summaries(records: QuerySet[CaModel], now: datetime) -> dict[int, AuthoritySummary]:
    """Use the CA's own certificate and the same active CRL ordering as CaModel."""
    active = CrlModel.objects.filter(ca_id=OuterRef('pk'), is_active=True).order_by('-this_update', '-pk')
    rows = (
        records.select_related('certificate__revoked_certificate', 'credential__certificate__revoked_certificate')
        .only(
            'is_active',
            'ca_type',
            'ca_role',
            'crl_cycle_enabled',
            'certificate__not_valid_before',
            'certificate__not_valid_after',
            'certificate__revoked_certificate__id',
            'credential__certificate__not_valid_before',
            'credential__certificate__not_valid_after',
            'credential__certificate__revoked_certificate__id',
        )
        .annotate(issued=Subquery(active.values('this_update')[:1]), due=Subquery(active.values('next_update')[:1]))
    )
    summaries = {}
    for ca in rows:
        cert = ca.ca_certificate_model
        health = 'unknown'
        if cert:
            health = classify_certificate(
                not_valid_before=cert.not_valid_before,
                not_valid_after=cert.not_valid_after,
                revoked=hasattr(cert, 'revoked_certificate'),
                as_of=now,
            )
        rank, _, label = presentation(health)
        crl, crl_label = _crl_state(ca, ca.issued, ca.due, now) if ca.is_issuing_ca else (State.ACTIVE, '')
        state = min(State(rank), crl)
        if state == State.ACTIVE and (not ca.is_active or State.NEUTRAL in (rank, crl)):
            state = State.NEUTRAL
        summaries[ca.pk] = AuthoritySummary(
            state, label, crl_label, cert.not_valid_after if cert and health == 'expiring' else None, ca.ca_role
        )
    return summaries


def domain_summaries(
    request: HttpRequest,
    records: QuerySet[DomainModel],
    now: datetime,
    issuers: dict[int, AuthoritySummary] | None = None,
) -> dict[int, DomainSummary]:
    """Group device states before search and disclosure, without joining hidden inventories."""
    domains = list(records.values_list('pk', 'issuing_ca_id', 'is_active'))
    if not request.user.has_perm(Perm.MANAGE_CAS):
        issuers = {}
    elif issuers is None:
        issuers = authority_summaries(CaModel.objects.filter(pk__in=[row[1] for row in domains]), now)
    counts: dict[int, dict[State, int]] = defaultdict(dict)
    if request.user.has_perm(Perm.MANAGE_DEVICES):
        devices = DeviceModel.objects.filter(domain_id__in=[row[0] for row in domains])
        grouped = (
            with_device_state(devices, '', now)
            .order_by()
            .values('domain_id', state=F('topology_state'))
            .annotate(total=Count('pk'))
        )
        for row in grouped:
            counts[row['domain_id']][State(row['state'])] = row['total']
    summaries = {}
    for pk, ca_id, active in domains:
        issuer = issuers.get(ca_id) if ca_id else None
        members = dict(sorted(counts[pk].items()))
        state = min(min(members, default=State.NEUTRAL), issuer.state if issuer else State.NEUTRAL)
        if not active and state == State.ACTIVE:
            state = State.NEUTRAL
        summaries[pk] = DomainSummary(
            state=state,
            issuer=issuer.state if issuer else None,
            devices=members,
            issuer_certificate=issuer.certificate if issuer else None,
            issuer_crl=issuer.crl if issuer else None,
        )
    return summaries
