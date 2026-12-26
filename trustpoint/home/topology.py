# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only topology scopes for the operational application."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from django.contrib import messages
from django.contrib.auth.decorators import login_required, permission_required
from django.core.exceptions import PermissionDenied
from django.db.models import Count, F, Prefetch, Q
from django.db.models.functions import Lower
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.vary import vary_on_headers

from agents.models import TrustpointAgent
from devices.models import DeviceModel
from devices.presentation import application_credential_route, domain_credential_route
from devices.views.clm import clm_device_context, save_clm_device_form
from management.models import NotificationModel, NotificationStatus
from onboarding.models import OnboardingProtocol
from pki.models import CaModel, DomainModel, IssuedCredentialModel
from pki.services.credential_renewal import credential_renewal_modes
from users.permissions import AppPermissions as Perm

from .templatetags.topology_navigation import topology_navigation
from .topology_health import DeviceState, attach_paths, credential_cards, device_state_conditions, with_device_state
from .topology_summaries import DomainSummary, authority_summaries, breakdown, domain_summaries

if TYPE_CHECKING:
    from collections.abc import Iterable
    from datetime import datetime

    from django.db.models import QuerySet
    from django.http import HttpRequest, HttpResponse

PREVIEW_LIMIT = 25
PREVIEW_SIZE = 10
VISIBLE_BADGES = 2


@dataclass
class AuthorityNode:
    """One recorded authority in the visible parent/child forest."""

    ca: CaModel
    visible: bool
    external: bool
    children: list[AuthorityNode] = field(default_factory=list)

    @property
    def context(self) -> bool:
        """Return whether this authority is shown only as relationship context."""
        return not self.visible

    @property
    def external_children(self) -> list[AuthorityNode]:
        """Return visible or context keyless children."""
        return [child for child in self.children if child.external]

    @property
    def managed_children(self) -> list[AuthorityNode]:
        """Return managed children crossing the Trustpoint boundary."""
        return [child for child in self.children if not child.external]


def _authority_forest(records: list[CaModel]) -> tuple[list[AuthorityNode], list[AuthorityNode], list[AuthorityNode]]:
    """Build the visible hierarchy and include outside parents as labeled context."""
    nodes = {
        ca.pk: AuthorityNode(ca=ca, visible=True, external=ca.ca_type == CaModel.CaTypeChoice.KEYLESS) for ca in records
    }
    pending = {ca.parent_ca_id for ca in records if ca.parent_ca_id and ca.parent_ca_id not in nodes}
    while pending:
        parents = list(CaModel.objects.filter(pk__in=pending).select_related('parent_ca'))
        pending = set()
        for parent in parents:
            if parent.pk in nodes:
                continue
            nodes[parent.pk] = AuthorityNode(
                ca=parent, visible=False, external=parent.ca_type == CaModel.CaTypeChoice.KEYLESS
            )
            if parent.parent_ca_id and parent.parent_ca_id not in nodes:
                pending.add(parent.parent_ca_id)
    roots: list[AuthorityNode] = []
    for node in nodes.values():
        parent_id = node.ca.parent_ca_id
        if parent_id and parent_id in nodes:
            nodes[parent_id].children.append(node)
        else:
            roots.append(node)

    def order(node: AuthorityNode) -> tuple[str, int]:
        return node.ca.unique_name.casefold(), node.ca.pk

    for node in nodes.values():
        node.children.sort(key=order)
    roots.sort(key=order)
    all_nodes = list(nodes.values())
    return [node for node in roots if node.external], [node for node in roots if not node.external], all_nodes


def _collection(request: HttpRequest, records: QuerySet[Any], **context: Any) -> dict[str, Any]:
    """Apply disclosure to matching records, leaving the full scope intact."""
    count = records.count()
    dense = count > PREVIEW_LIMIT
    expanded = request.GET.get('show') == 'all'
    return {
        **context,
        'matches': count,
        'dense': dense,
        'expanded': expanded,
        'records': records[:PREVIEW_SIZE] if dense and not expanded else records,
    }


@login_required
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def overview(request: HttpRequest) -> HttpResponse:
    """Summarize the full permitted scope at one evaluation time."""
    now = timezone.now()
    context: dict[str, Any] = {}
    issuers = {}
    if request.user.has_perm(Perm.MANAGE_CAS):
        issuers = authority_summaries(CaModel.objects.exclude(ca_type=CaModel.CaTypeChoice.KEYLESS), now)
        for key, role in (('issuing', CaModel.CaRole.ISSUING), ('management', CaModel.CaRole.MANAGEMENT)):
            counts = breakdown(item.state for item in issuers.values() if item.role == role)
            context[key] = sum(counts.values())
            context[key + '_states'] = counts
        combined: dict[DeviceState, int] = {}
        for counts in (context['issuing_states'], context['management_states']):
            for state, count in counts.items():
                combined[state] = combined.get(state, 0) + count
        context['authorities'] = context['issuing'] + context['management']
        context['authority_states'] = dict(sorted(combined.items()))
    if request.user.has_perm(Perm.MANAGE_DOMAINS):
        domains = domain_summaries(request, DomainModel.objects.all(), now, issuers)
        context['domains'] = len(domains)
        context['domain_states'] = breakdown(item.state for item in domains.values())
    if request.user.has_perm(Perm.MANAGE_DEVICES):
        grouped = (
            with_device_state(DeviceModel.objects.all(), '', now)
            .order_by()
            .values(state=F('topology_state'))
            .annotate(total=Count('pk'))
        )
        context['device_states'] = dict(sorted({DeviceState(row['state']): row['total'] for row in grouped}.items()))
        context['devices'] = sum(context['device_states'].values())
    return render(request, 'home/topology/overview.html', context)


@login_required
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def management(request: HttpRequest) -> HttpResponse:
    """Group management destinations without exposing inaccessible sections."""
    nav = topology_navigation(request)
    sections = {
        title: nav[key]
        for key, title in (('system', _('System')), ('access', _('Access')), ('monitoring', _('Monitoring')))
        if key in nav
    }
    if not sections:
        raise PermissionDenied
    return render(request, 'home/topology/management.html', {'sections': sections})


@permission_required(Perm.MANAGE_WORKFLOWS, raise_exception=True)
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def workflows(request: HttpRequest) -> HttpResponse:
    """Show the workflow manager canvas. Approvers enter Waiting directly."""
    return render(request, 'home/topology/workflows.html')


@permission_required(Perm.MANAGE_CAS, raise_exception=True)
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def authorities(request: HttpRequest, group: str) -> HttpResponse:
    """Show recorded hierarchy in the selected role or external group."""
    groups = {
        'issuing': (_('Issuing CAs'), CaModel.CaRole.ISSUING),
        'management': (_('Management CAs'), CaModel.CaRole.MANAGEMENT),
        'external': (_('Keyless CAs'), None),
        'all': (_('Certificate authorities'), 'all'),
    }
    if group not in groups:
        raise Http404
    title, role = groups[group]
    now = timezone.now()
    records = CaModel.objects.select_related('parent_ca').order_by(Lower('unique_name'), 'pk')
    if role is None:
        records = records.filter(ca_type=CaModel.CaTypeChoice.KEYLESS)
    elif role == 'all':
        records = records.exclude(ca_type=CaModel.CaTypeChoice.KEYLESS)
    else:
        records = records.exclude(ca_type=CaModel.CaTypeChoice.KEYLESS).filter(ca_role=role)
    records = records.filter(unique_name__icontains=request.GET.get('q', '').strip())
    selected_state = request.GET.get('state', '')
    health: dict[int, Any] = {}
    if selected_state in {str(value) for value in DeviceState.values}:
        health = authority_summaries(CaModel.objects.filter(pk__in=records.values('pk')), now)
        records = records.filter(pk__in=[pk for pk, item in health.items() if str(item.state.value) == selected_state])
    table_scope = {'scope': group} if group in {'issuing', 'management', 'external'} else {}
    context = _collection(
        request,
        records,
        title=title,
        group=group,
        keyless=CaModel.CaTypeChoice.KEYLESS,
        state_choices=DeviceState.choices,
        topology_table=reverse('pki:cas', query=table_scope),
        list_view='table' if request.GET.get('view') == 'table' else 'tiles',
    )
    external_roots, managed_roots, all_nodes = _authority_forest(list(context['records']))
    context.update(external_roots=external_roots, managed_roots=managed_roots)
    missing_health = [node.ca.pk for node in all_nodes if node.ca.pk not in health]
    if missing_health:
        health.update(authority_summaries(CaModel.objects.filter(pk__in=missing_health), now))
    context['health'] = health
    context['legacy_root'] = CaModel.CaTypeChoice.AUTOGEN_ROOT
    return render(request, 'home/topology/authorities.html', context)


def _domains(request: HttpRequest, records: QuerySet[DomainModel]) -> QuerySet[DomainModel]:
    """Add only the relationships visible to this user."""
    if request.user.has_perm(Perm.MANAGE_CAS):
        records = records.select_related('issuing_ca')
    if request.user.has_perm(Perm.MANAGE_DEVICES):
        records = records.annotate(device_count=Count('devices'))
    return records.filter(unique_name__icontains=request.GET.get('q', '').strip()).order_by(Lower('unique_name'), 'pk')


@permission_required(Perm.MANAGE_CAS, raise_exception=True)
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def authority(request: HttpRequest, pk: int) -> HttpResponse:
    """Display the authority's stored neighbors and available related tables."""
    now = timezone.now()
    ca = get_object_or_404(CaModel.objects.select_related('parent_ca'), pk=pk)
    external = ca.ca_type == CaModel.CaTypeChoice.KEYLESS
    group = 'external' if external else ('management' if ca.is_management_ca else 'issuing')
    table = reverse('pki:cas', query={'record': pk})
    related = {table: ca.unique_name, reverse('pki:crls', query={'ca': pk}): _('CRLs')}
    health = authority_summaries(CaModel.objects.filter(pk=pk), now)[pk]
    context: dict[str, Any] = {
        'ca': ca,
        'health': health,
        'group': group,
        'external': external,
        'legacy_root': CaModel.CaTypeChoice.AUTOGEN_ROOT,
        'keyless': CaModel.CaTypeChoice.KEYLESS,
        'managed_children': ca.child_cas.exclude(ca_type=CaModel.CaTypeChoice.KEYLESS).order_by('unique_name'),
        'external_children': ca.child_cas.filter(ca_type=CaModel.CaTypeChoice.KEYLESS).order_by('unique_name'),
        'external_parent': ca.parent_ca and ca.parent_ca.ca_type == CaModel.CaTypeChoice.KEYLESS,
        'related_tables': related,
        'topology_table': table,
    }
    context.update(_health_notification_links(request, ca, health.state))
    if (
        request.user.has_perm(Perm.MANAGE_DOMAINS)
        and ca.can_issue_endpoint_certificates
        and ca.ca_type != CaModel.CaTypeChoice.AUTOGEN_ROOT
    ):
        related[reverse('pki:domains', query={'issuing_ca': pk})] = _('Domains')
        context.update(_domain_collection(request, ca.domains.all(), now))
    return render(request, 'home/topology/authority.html', context)


def _focus_result(request: HttpRequest, scope: QuerySet[Any], matches: QuerySet[Any], context: dict[str, Any]) -> None:
    """Resolve a creation result only inside its authorized parent, independently of filtering."""
    key = request.GET.get('focus', '')
    if not key.isascii() or not key.isdecimal() or len(key) > len(str(2**63 - 1)) or int(key) >= 2**63:
        return
    selected = scope.filter(pk=int(key)).first()
    if selected is None:
        return
    context['focus_record'] = selected
    if not any(item.pk == selected.pk for item in context['records']):
        context['outside_preview'] = True
        context['excluded'] = not matches.filter(pk=selected.pk).exists()


def _domain_collection(request: HttpRequest, records: QuerySet[DomainModel], now: datetime) -> dict[str, Any]:
    matches = _domains(request, records)
    selected_state = request.GET.get('state', '')
    if selected_state in {str(value) for value in DeviceState.values}:
        summaries = domain_summaries(request, matches, now)
        matches = matches.filter(
            pk__in=[pk for pk, summary in summaries.items() if str(summary.state.value) == selected_state]
        )
    context = _collection(
        request,
        matches,
        state_choices=DeviceState.choices,
        list_view='table' if request.GET.get('view') == 'table' else 'tiles',
    )
    _focus_result(request, records, matches, context)
    shown = list(DomainModel.objects.filter(pk__in=[item.pk for item in context['records']]))
    summaries = domain_summaries(request, DomainModel.objects.filter(pk__in=[item.pk for item in shown]), now)
    context['summaries'] = _with_domain_notification_links(request, shown, summaries)
    return context


def _health_notification_links(request: HttpRequest, ca: CaModel, state: DeviceState) -> dict[str, Any]:
    """Link an authority warning to its open notification or a CA-filtered list."""
    if state not in (DeviceState.WARNING, DeviceState.CRITICAL) or not request.user.has_perm(Perm.MANAGE_NOTIFICATIONS):
        return {}
    notifications = NotificationModel.objects.filter(issuing_ca_id=ca.pk).exclude(
        statuses__status=NotificationStatus.StatusChoices.SOLVED
    )
    count = notifications.count()
    if count == 1:
        notification_pk = notifications.values_list('pk', flat=True).first()
        url = reverse(
            'management:notification_details',
            args=[notification_pk],
            query={'next': request.get_full_path()},
        )
    else:
        url = reverse('management:notifications', query={'issuing_ca': ca.pk})
    return {'health_notification_url': url, 'health_notification_count': count}


def _with_domain_notification_links(
    request: HttpRequest,
    domains: Iterable[DomainModel],
    summaries: dict[int, DomainSummary],
) -> dict[int, DomainSummary]:
    """Attach the issuer notification link for domains whose issuer needs attention."""
    if not request.user.has_perm(Perm.MANAGE_NOTIFICATIONS):
        return summaries
    targets = {
        domain.pk: domain.issuing_ca_id
        for domain in domains
        if domain.pk in summaries
        and domain.issuing_ca_id
        and summaries[domain.pk].issuer in (DeviceState.WARNING, DeviceState.CRITICAL)
    }
    if not targets:
        return summaries
    rows = (
        NotificationModel.objects.filter(issuing_ca_id__in=set(targets.values()))
        .exclude(statuses__status=NotificationStatus.StatusChoices.SOLVED)
        .order_by('pk')
        .values_list('issuing_ca_id', 'domain_id', 'pk')
    )
    by_ca_wide: dict[int, list[int]] = {}
    by_domain: dict[tuple[int, int], list[int]] = {}
    for ca_id, domain_id, notification_pk in rows:
        if domain_id is None:
            by_ca_wide.setdefault(ca_id, []).append(notification_pk)
        else:
            by_domain.setdefault((ca_id, domain_id), []).append(notification_pk)
    next_url = request.get_full_path()
    updated = dict(summaries)
    for domain_pk, ca_id in targets.items():
        pks = by_domain.get((ca_id, domain_pk)) or by_ca_wide.get(ca_id, [])
        if len(pks) == 1:
            url = reverse('management:notification_details', args=[pks[0]], query={'next': next_url})
        else:
            url = reverse('management:notifications', query={'issuing_ca': ca_id})
        updated[domain_pk] = replace(
            summaries[domain_pk],
            issuer_notification_url=url,
            issuer_notification_count=len(pks),
        )
    return updated


@permission_required(Perm.MANAGE_DOMAINS, raise_exception=True)
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def domains(request: HttpRequest) -> HttpResponse:
    """List domains with their visible issuer and device count."""
    context = _domain_collection(request, DomainModel.objects.all(), timezone.now())
    context['topology_table'] = reverse('pki:domains')
    return render(request, 'home/topology/domains.html', context)


def _device_records() -> QuerySet[DeviceModel]:
    """Read display fields without fetching onboarding secrets."""
    return DeviceModel.objects.select_related(
        'domain__issuing_ca', 'domain', 'onboarding_config', 'no_onboarding_config'
    ).only(
        'common_name',
        'serial_number',
        'device_type',
        'rfc_4122_uuid',
        'created_at',
        'domain__unique_name',
        'domain__is_active',
        'domain__issuing_ca__unique_name',
        'onboarding_config__onboarding_status',
        'onboarding_config__onboarding_protocol',
        'onboarding_config__pki_protocols',
        'no_onboarding_config__pki_protocols',
    )


def _device_revision(request: HttpRequest, rows: list[tuple[Any, list[dict[str, Any]]]]) -> str:
    """Compare expanded tiles without sending thousands of unchanged cards on every poll."""
    show_domain = request.user.has_perm(Perm.MANAGE_DOMAINS)
    digest = hashlib.sha256()
    for device, badges in rows:
        config = device.onboarding_config or device.no_onboarding_config
        agents = sorted((agent.pk, agent.name) for agent in device.agents.all())
        tile = (
            device.pk,
            device.common_name,
            device.topology_state,
            bool(device.domain_id),
            device.domain.unique_name if show_domain and device.domain_id else None,
            config.pki_protocols if config else None,
            device.onboarding_config.onboarding_protocol if device.onboarding_config else None,
            device.onboarding_config.onboarding_status if device.onboarding_config else None,
            agents,
            len(badges),
            [
                (
                    card['pk'],
                    card['certificate_profile__display_name']
                    or card['certificate_profile__unique_name']
                    or card['common_name'],
                    card['status'],
                )
                for card in badges[:VISIBLE_BADGES]
            ],
            badges[VISIBLE_BADGES]['status'] if len(badges) > VISIBLE_BADGES else None,
        )
        digest.update(json.dumps(tile).encode())
    return digest.hexdigest()


def _devices(request: HttpRequest, as_of: datetime, domain: DomainModel | None = None) -> dict[str, Any]:
    """Filter before disclosure, preserving actual membership for every visible record."""
    records = _device_records().prefetch_related(
        Prefetch('agents', queryset=TrustpointAgent.objects.only('pk', 'name', 'device_id'))
    )
    table_query: dict[str, str] = {}
    if domain:
        records = records.filter(domain=domain)
        table_query['domain'] = str(domain.pk)
    elif request.GET.get('unassigned') == '1':
        records = records.filter(domain__isnull=True)
        table_query['unassigned'] = 'true'
    scope = records
    total = records.count()
    search = request.GET.get('q', '').strip()
    if search:
        records = records.filter(Q(common_name__icontains=search) | Q(serial_number__icontains=search))
    types = DeviceModel.DeviceType.choices
    selected_type = request.GET.get('type', '')
    if selected_type in {str(value) for value, label in types}:
        records = records.filter(device_type=int(selected_type))
    records = with_device_state(records, request.GET.get('state', ''), as_of)
    order = [] if request.GET.get('sort') == 'name' else ['topology_state']
    records = records.order_by(*order, Lower('common_name'), 'pk')
    context = _collection(
        request,
        records,
        total=total,
        device_types=types,
        device_states=DeviceState.choices,
        state_choices=DeviceState.choices,
        topology_table=reverse('devices:devices', query=table_query),
    )
    visible = context['records']
    cards = credential_cards([item.pk for item in visible], as_of)
    if domain:
        _focus_result(request, scope, records, context)
        if 'focus_record' in context:
            selected = context['focus_record']
            context['follow_up'] = reverse('home:device', args=[selected.pk])
        context['via'] = (
            'issuer' if request.GET.get('via') == 'issuer' and request.user.has_perm(Perm.MANAGE_CAS) else 'domain'
        )
    rows = [(item, cards.get(item.pk, [])) for item in visible]
    context['device_rows'] = rows
    context['list_view'] = 'table' if request.GET.get('view') == 'table' else 'tiles'
    if context['dense'] and context['expanded']:
        context['device_revision'] = _device_revision(request, rows)
    return context


@permission_required(Perm.MANAGE_DEVICES, raise_exception=True)
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def devices(request: HttpRequest) -> HttpResponse:
    """Open the cross-domain inventory, including devices with no recorded domain."""
    return render(request, 'home/topology/devices.html', _devices(request, timezone.now()))


@permission_required(Perm.MANAGE_DOMAINS, raise_exception=True)
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def domain(request: HttpRequest, pk: int) -> HttpResponse:
    """Display one domain and, when permitted, the devices belonging to it."""
    record = get_object_or_404(DomainModel, pk=pk)
    now = timezone.now()
    summaries = domain_summaries(request, DomainModel.objects.filter(pk=pk), now)
    summary = _with_domain_notification_links(request, [record], summaries)[pk]
    context: dict[str, Any] = {'domain': record, 'summary': summary}
    if request.user.has_perm(Perm.MANAGE_DEVICES):
        context.update(_devices(request, now, record))
    else:
        context['global_tables_only'] = True
    return render(request, 'home/topology/devices.html', context)


def _device_agent_details(record: DeviceModel, clm: dict[str, Any]) -> tuple[TrustpointAgent | None, list[Any]]:
    """Return the linked agent and its profile assignments for the device detail view."""
    agent = clm.get('agent') or (
        record.agents.first() if record.device_type == DeviceModel.DeviceType.AGENT_ONE_TO_ONE else None
    )
    if agent is None:
        return None, []
    profiles = list(
        agent.assigned_profiles.select_related('workflow_definition')
        .defer('workflow_definition__secrets')
        .order_by('workflow_definition__name')
    )
    return agent, profiles


@permission_required(Perm.MANAGE_DEVICES, raise_exception=True)
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def device(request: HttpRequest, pk: int) -> HttpResponse:
    """Inspect and manage one device without exposing onboarding secrets or private keys."""
    record = get_object_or_404(_device_records(), pk=pk)
    has_settings = bool(record.onboarding_config or record.no_onboarding_config)
    bound_form = None
    if request.method == 'POST' and has_settings:
        bound_form = save_clm_device_form(request, record)
        if not bound_form.errors:
            messages.success(request, _('Device settings updated.'))
            return HttpResponseRedirect(request.get_full_path())
    issue = application_credential_route(request, record)
    issue_domain = ''
    if record.domain and record.domain.is_active and record.device_type != DeviceModel.DeviceType.AGENT_ONE_TO_ONE:
        issue_domain = domain_credential_route(request, record)
    as_of = timezone.now()
    cards = credential_cards([pk], as_of).get(pk, [])
    deployments = list(
        record.gds_push_certificate_mappings.filter(enabled=True).only(
            'certificate_group_name', 'certificate_type_name', 'deployment_status'
        )
    )
    device_state, state_reasons = device_state_conditions(record, cards, deployments)
    selected = request.GET.get('issuance')
    if selected and not any(str(card['pk']) == selected for card in cards):
        raise Http404
    dense = len(cards) > PREVIEW_LIMIT
    expanded = request.GET.get('show') == 'all'
    limit = PREVIEW_SIZE if dense and not expanded else len(cards)
    groups: dict[str, list[dict[str, Any]]] = {}
    for index, card in enumerate(cards):
        card['selected'] = str(card['pk']) == selected
        if card['selected'] or index < limit:
            is_domain = card['issued_credential_type'] == IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL
            title = _('Domain credentials') if is_domain else _('Application credentials')
            groups.setdefault(title, []).append(card)
    visible_cards = [card for group in groups.values() for card in group]
    attach_paths(visible_cards, as_of)
    modes = (
        credential_renewal_modes([card['credential_id'] for card in visible_cards if not card['remote']])
        if request.user.has_perm(Perm.ISSUE_CERTIFICATES) and record.domain and record.domain.is_active
        else {}
    )
    for card in visible_cards:
        card['renewal_mode'] = modes.get(card['credential_id'], '')
    if has_settings:
        clm = clm_device_context(request, record)
        if bound_form is not None:
            clm['device_form'] = bound_form
    else:
        clm = {'device_form': None, 'can_change_secret': False, 'is_agent_device': False}
    agent, agent_profiles = _device_agent_details(record, clm)
    context = {
        'device': record,
        'issue_application': reverse(issue, args=[pk]) if issue else '',
        'issue_domain': issue_domain,
        'device_state': device_state,
        'state_reasons': state_reasons,
        'zero_touch': record.onboarding_config
        and record.onboarding_config.onboarding_protocol == OnboardingProtocol.AOKI,
        'topology_table': reverse('devices:devices', query={'common_name': record.common_name}),
        'groups': groups,
        'list_view': 'table' if request.GET.get('view') == 'table' else 'tiles',
        'dense': dense,
        'expanded': expanded,
        'matches': len(cards),
        'deployments': deployments,
        'device_form': clm['device_form'],
        'can_change_secret': clm['can_change_secret'],
        'is_agent_device': clm['is_agent_device'],
        'agent': agent,
        'agent_profiles': agent_profiles,
        'agent_device_type': DeviceModel.DeviceType.AGENT_ONE_TO_ONE.value,
        'agent_setup': clm.get('issue_domain_cred_agent_url'),
    }
    return render(request, 'home/topology/device.html', context)
