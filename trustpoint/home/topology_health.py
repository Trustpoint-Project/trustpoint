# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Credential presentation using the shared certificate health rules."""

from __future__ import annotations

from typing import TYPE_CHECKING

from django.db.models import Case, IntegerChoices, IntegerField, OuterRef, Subquery, Value, When
from django.db.models.functions import Coalesce, Least
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from devices.health import DEVICE_EXPIRY_DAYS
from devices.models import GdsPushCertificateMapping
from onboarding.models import OnboardingStatus
from pki.models import CaModel, IssuedCredentialModel
from pki.models.credential import CertificateChainOrderModel
from pki.models.issued_credential import RemoteIssuedCredentialModel
from pki.services.certificate_health import certificate_health_conditions, classify_certificate

if TYPE_CHECKING:
    from datetime import datetime
    from typing import Any

    from django.db.models import QuerySet

    from devices.models import DeviceModel

REMOTE_RA_TYPES = (CaModel.CaTypeChoice.REMOTE_CMP_RA, CaModel.CaTypeChoice.REMOTE_EST_RA)


class DeviceState(IntegerChoices):
    """Worst recorded condition first, independent of the legacy table ranking."""

    CRITICAL = 0, gettext_lazy('Critical')
    WARNING = 1, gettext_lazy('Warning')
    ACTIVE = 2, gettext_lazy('Active')
    NEUTRAL = 3, gettext_lazy('Neutral')


def _worst(records: QuerySet[Any], rank: Case) -> Subquery:
    """Return one severity per device without multiplying rows across relationships."""
    rows = records.filter(device_id=OuterRef('pk')).annotate(rank=rank).order_by('rank')
    return Subquery(rows.values('rank')[:1], output_field=IntegerField())


def with_device_state(records: QuerySet[DeviceModel], selected_state: str, as_of: datetime) -> QuerySet[DeviceModel]:
    """Evaluate the primary certificates, onboarding and enabled deployments before slicing."""
    conditions = certificate_health_conditions(
        prefix='credential__certificate__', as_of=as_of, expiry_days=DEVICE_EXPIRY_DAYS
    )
    certificate = Case(
        When(conditions['revoked'] | conditions['expired'], then=Value(DeviceState.CRITICAL)),
        When(conditions['expiring'] | conditions['not_yet_valid'], then=Value(DeviceState.WARNING)),
        When(conditions['valid'], then=Value(DeviceState.ACTIVE)),
        default=Value(DeviceState.NEUTRAL),
    )
    kinds = RemoteIssuedCredentialModel.RemoteIssuedCredentialType
    remote = RemoteIssuedCredentialModel.objects.filter(
        issued_credential_type__in=[kinds.DOMAIN_CREDENTIAL, kinds.RA_DEVICE], credential__certificate__isnull=False
    )
    local = IssuedCredentialModel.objects.filter(credential__certificate__isnull=False)
    primary = Case(
        When(domain__issuing_ca__ca_type__in=REMOTE_RA_TYPES, then=_worst(remote, certificate)),
        default=_worst(local, certificate),
    )
    status = GdsPushCertificateMapping.DeploymentStatus
    deployment = _worst(
        GdsPushCertificateMapping.objects.filter(enabled=True),
        Case(
            When(deployment_status=status.FAILED, then=Value(DeviceState.CRITICAL)),
            When(deployment_status__in=[status.PENDING, status.UNVERIFIED], then=Value(DeviceState.WARNING)),
            When(deployment_status=status.DEPLOYED, then=Value(DeviceState.ACTIVE)),
            default=Value(DeviceState.NEUTRAL),
        ),
    )
    onboarding = Case(
        When(onboarding_config__onboarding_status=OnboardingStatus.PENDING, then=Value(DeviceState.WARNING)),
        When(onboarding_config__onboarding_status=OnboardingStatus.ONBOARDED, then=Value(DeviceState.ACTIVE)),
        default=Value(DeviceState.NEUTRAL),
    )
    annotated = records.annotate(
        topology_state=Least(
            Coalesce(primary, DeviceState.NEUTRAL), Coalesce(deployment, DeviceState.NEUTRAL), onboarding
        )
    )
    if selected_state in {str(value) for value in DeviceState.values}:
        return annotated.filter(topology_state=int(selected_state))
    return annotated


def credential_cards(device_ids: list[int], as_of: datetime) -> dict[int, list[dict[str, Any]]]:
    """Batch visible device issuances, keeping repeated profiles and distinct primary states."""
    kinds = RemoteIssuedCredentialModel.RemoteIssuedCredentialType
    local = IssuedCredentialModel.objects.filter(device_id__in=device_ids).exclude(
        device__domain__issuing_ca__ca_type__in=REMOTE_RA_TYPES
    )
    remote = RemoteIssuedCredentialModel.objects.filter(
        device_id__in=device_ids,
        device__domain__issuing_ca__ca_type__in=REMOTE_RA_TYPES,
        issued_credential_type__in=[kinds.DOMAIN_CREDENTIAL, kinds.RA_DEVICE],
    )
    fields = (
        'device_id',
        'pk',
        'issued_credential_type',
        'certificate_profile__display_name',
        'certificate_profile__unique_name',
        'common_name',
        'credential_id',
        'credential__certificate__common_name',
        'credential__certificate_id',
        'credential__certificate__not_valid_before',
        'credential__certificate__not_valid_after',
        'credential__certificate__revoked_certificate__pk',
    )
    cards: dict[int, list[dict[str, Any]]] = {}
    for remote_flag, rows in ((False, local.values(*fields)), (True, remote.values(*fields))):
        for row in rows:
            health = 'unknown'
            if row['credential__certificate_id']:
                health = classify_certificate(
                    not_valid_before=row['credential__certificate__not_valid_before'],
                    not_valid_after=row['credential__certificate__not_valid_after'],
                    revoked=row['credential__certificate__revoked_certificate__pk'] is not None,
                    as_of=as_of,
                    expiry_days=DEVICE_EXPIRY_DAYS,
                )
            rank, severity, label = presentation(health)
            cards.setdefault(row['device_id'], []).append(
                {
                    **row,
                    'rank': rank,
                    'severity': severity,
                    'status': label,
                    'health': health,
                    'remote': remote_flag,
                }
            )
    for items in cards.values():
        items.sort(key=lambda card: (card['rank'], card['pk']))
    return cards


def presentation(health: str) -> tuple[int, str, str]:
    """Share labels and colors between primary certificates and recorded members."""
    states = {
        'revoked': (0, 'critical', _('Revoked')),
        'expired': (0, 'critical', _('Expired')),
        'expiring': (1, 'warning', _('Expiring')),
        'not_yet_valid': (1, 'warning', _('Not yet valid')),
        'valid': (2, 'valid', _('Valid')),
        'unknown': (3, 'neutral', _('Unknown')),
    }
    return states[health]


def path_members(
    rows: QuerySet[CertificateChainOrderModel], as_of: datetime
) -> dict[tuple[int, int], list[dict[str, Any]]]:
    """Keep stored positions and separate primary certificates across renewals."""
    paths: dict[tuple[int, int], list[dict[str, Any]]] = {}
    entries = rows.select_related('certificate__revoked_certificate').only(
        'credential_id',
        'primary_certificate_id',
        'certificate__common_name',
        'certificate__not_valid_before',
        'certificate__not_valid_after',
        'certificate__revoked_certificate__id',
    )
    for entry in entries.order_by('order'):
        cert = entry.certificate
        health = classify_certificate(
            not_valid_before=cert.not_valid_before,
            not_valid_after=cert.not_valid_after,
            revoked=hasattr(cert, 'revoked_certificate'),
            as_of=as_of,
        )
        rank, severity, label = presentation(health)
        paths.setdefault((entry.credential_id, entry.primary_certificate_id), []).append(
            {
                'pk': cert.pk,
                'name': cert.common_name,
                'status': label,
                'severity': severity,
                'rank': rank,
                'expires': cert.not_valid_after,
                'health': health,
            }
        )
    return paths


def attach_paths(cards: list[dict[str, Any]], as_of: datetime) -> None:
    """Load displayed paths together and summarize only the worst recorded exception."""
    rows = CertificateChainOrderModel.objects.filter(
        credential_id__in=[card['credential_id'] for card in cards],
        primary_certificate_id__in=[card['credential__certificate_id'] for card in cards],
    )
    paths = path_members(rows, as_of)
    priority = ('revoked', 'expired', 'not_yet_valid', 'expiring')
    for card in cards:
        members = paths.get((card['credential_id'], card['credential__certificate_id']), [])
        card['members'] = members
        for condition in priority:
            count = sum(member['health'] == condition for member in members)
            if count:
                _, severity, label = presentation(condition)
                card['exception'] = {'count': count, 'severity': severity, 'status': label}
                break


def device_state_conditions(
    record: DeviceModel,
    cards: list[dict[str, Any]],
    deployments: list[GdsPushCertificateMapping],
) -> tuple[DeviceState, list[dict[str, str]]]:
    """Explain the device state using the same primary, onboarding and deployment rules."""
    states: list[DeviceState] = []
    reasons: list[tuple[DeviceState, str]] = []
    card_states = {
        'critical': DeviceState.CRITICAL,
        'warning': DeviceState.WARNING,
        'valid': DeviceState.ACTIVE,
    }
    for card in cards:
        state = card_states.get(card['severity'], DeviceState.NEUTRAL)
        states.append(state)
        if state in (DeviceState.CRITICAL, DeviceState.WARNING):
            name = (
                card.get('certificate_profile__display_name')
                or card.get('certificate_profile__unique_name')
                or card.get('common_name')
                or ''
            )
            reasons.append(
                (state, _('Primary certificate · %(name)s · %(status)s') % {'name': name, 'status': card['status']})
            )
    config = record.onboarding_config
    if config:
        if config.onboarding_status == OnboardingStatus.PENDING:
            states.append(DeviceState.WARNING)
            reasons.append(
                (
                    DeviceState.WARNING,
                    _('Onboarding · %(protocol)s · %(status)s')
                    % {
                        'protocol': config.get_onboarding_protocol_display(),
                        'status': config.get_onboarding_status_display(),
                    },
                )
            )
        elif config.onboarding_status == OnboardingStatus.ONBOARDED:
            states.append(DeviceState.ACTIVE)
        else:
            states.append(DeviceState.NEUTRAL)
    else:
        states.append(DeviceState.NEUTRAL)
    status = GdsPushCertificateMapping.DeploymentStatus
    deployment_states: dict[str, DeviceState] = {
        status.FAILED.value: DeviceState.CRITICAL,
        status.PENDING.value: DeviceState.WARNING,
        status.UNVERIFIED.value: DeviceState.WARNING,
        status.DEPLOYED.value: DeviceState.ACTIVE,
    }
    for mapping in deployments:
        state = deployment_states.get(mapping.deployment_status, DeviceState.NEUTRAL)
        states.append(state)
        if state in (DeviceState.CRITICAL, DeviceState.WARNING):
            reasons.append(
                (
                    state,
                    _('Deployment · %(group)s %(type)s · %(status)s')
                    % {
                        'group': mapping.certificate_group_name,
                        'type': mapping.certificate_type_name,
                        'status': mapping.get_deployment_status_display(),
                    },
                )
            )
    ordered = sorted(reasons, key=lambda item: item[0])
    return min(states, default=DeviceState.NEUTRAL), [
        {
            'severity': 'critical' if state == DeviceState.CRITICAL else 'warning',
            'text': text,
        }
        for state, text in ordered
    ]
