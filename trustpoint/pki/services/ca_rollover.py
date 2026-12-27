# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Service layer for Issuing CA rollover operations."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import TYPE_CHECKING, cast

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import F, Q
from django.utils import timezone

from management.models import AuditLog
from pki.models import CaModel
from pki.models.ca_rollover import CaRolloverModel, CaRolloverState, CaRolloverStrategyType
from pki.rollover.registry import rollover_registry
from pki.services.ca_chain import is_issued_by, root_anchor

if TYPE_CHECKING:
    from datetime import datetime

    from django import forms
    from django.contrib.auth.models import AnonymousUser
    from django.db.models import QuerySet

    from agents.models import AgentAssignedProfile
    from pki.models.domain import DomainModel
    from pki.rollover.base import RolloverStrategy
    from users.models import TrustpointUser

logger = logging.getLogger(__name__)
_SPIFFE_PROFILE_NAMES = ('spiffe_x509_svid', 'margo_wfm', 'margo_wfm_client')


class CaRolloverError(Exception):
    """Raised when a CA rollover operation fails."""


class RolloverBlockedError(CaRolloverError):
    """An actionable lifecycle blocker that may be displayed to operators."""


class TransitionPendingError(RolloverBlockedError):
    """The scheduled cutover must wait for a preparation check."""


class CaRolloverService:
    """Orchestrates Issuing CA rollover workflows.

    Delegates provisioning-specific logic to the appropriate RolloverStrategy.
    """

    @staticmethod
    def get_strategy(strategy_type: CaRolloverStrategyType) -> RolloverStrategy:
        """Resolve a strategy by its type identifier.

        :param strategy_type: The strategy type to look up.
        :returns: The registered RolloverStrategy instance.
        :raises CaRolloverError: If the strategy type is not registered.
        """
        try:
            return rollover_registry.get(strategy_type)
        except KeyError as exc:
            raise CaRolloverError(str(exc)) from exc

    @staticmethod
    def get_available_strategies() -> list[tuple[str, str]]:
        """Return the list of available rollover strategies for form dropdowns.

        :returns: List of (value, label) tuples.
        """
        return rollover_registry.get_available()

    @staticmethod
    def plan_rollover(
        old_ca: CaModel,
        strategy_type: CaRolloverStrategyType,
        form: forms.Form,
        initiated_by: TrustpointUser | None = None,
    ) -> CaRolloverModel:
        """Plan and create a new CA rollover.

        :param old_ca: The current Issuing CA being replaced.
        :param strategy_type: Which provisioning strategy to use.
        :param form: The validated strategy-specific form.
        :param initiated_by: The user who initiated the rollover.
        :returns: The created CaRolloverModel.
        :raises CaRolloverError: If validation or creation fails.
        """
        local_types = {
            old_ca.CaTypeChoice.AUTOGEN,
            old_ca.CaTypeChoice.LOCAL_UNPROTECTED,
            old_ca.CaTypeChoice.LOCAL_PKCS11,
            old_ca.CaTypeChoice.SELF_SIGNED,
        }
        if old_ca.ca_type not in local_types:
            msg = 'Only locally managed Issuing CAs can be rolled over.'
            raise CaRolloverError(msg)
        if old_ca.ca_role != CaModel.CaRole.ISSUING:
            msg = 'Only CAs with the Issuing role can be rolled over.'
            raise CaRolloverError(msg)

        try:
            with transaction.atomic():
                locked_ca = type(old_ca).objects.select_for_update().get(pk=old_ca.pk)
                active_exists = CaRolloverModel.objects.filter(
                    old_issuing_ca=locked_ca,
                    state__in=[
                        CaRolloverState.PLANNED,
                        CaRolloverState.AWAITING_NEW_CA,
                        CaRolloverState.PREPARATION,
                        CaRolloverState.TRANSITION,
                    ],
                ).exists()
                if active_exists:
                    msg = f'Issuing CA "{old_ca}" already has an active rollover.'
                    raise CaRolloverError(msg)

                completed_exists = CaRolloverModel.objects.filter(
                    old_issuing_ca=locked_ca,
                    state=CaRolloverState.COMPLETED,
                ).exists()
                if completed_exists:
                    msg = f'Issuing CA "{old_ca}" has already been rolled over. A second rollover is not permitted.'
                    raise CaRolloverError(msg)

                strategy = CaRolloverService.get_strategy(strategy_type)
                new_ca = strategy.create_new_ca(form, locked_ca)
                transition_scheduled_at = (
                    form.cleaned_data.get('transition_scheduled_at') if hasattr(form, 'cleaned_data') else None
                )
                notes = form.cleaned_data.get('notes', '') if hasattr(form, 'cleaned_data') else ''
                initial_state = (
                    CaRolloverState.AWAITING_NEW_CA if strategy.awaits_new_ca_certificate else CaRolloverState.PLANNED
                )
                rollover = CaRolloverModel.objects.create(
                    old_issuing_ca=locked_ca,
                    new_issuing_ca=new_ca,
                    state=initial_state,
                    strategy_type=strategy_type,
                    transition_scheduled_at=transition_scheduled_at,
                    initiated_by=initiated_by,
                    notes=notes,
                )
        except IntegrityError as exc:
            msg = f'Issuing CA "{old_ca}" already has an active rollover.'
            raise CaRolloverError(msg) from exc

        logger.info(
            'Planned CA rollover %s (%s): %s → %s [state=%s]',
            rollover.pk,
            strategy_type,
            old_ca,
            new_ca or '(pending)',
            initial_state,
        )
        return rollover

    @staticmethod
    @transaction.atomic
    def complete_awaiting_rollover_for_ca(ca: CaModel) -> CaRolloverModel | None:
        """Validate a requested CA certificate and make its rollover startable."""
        rollover = (
            CaRolloverModel.objects.select_for_update()
            .filter(new_issuing_ca=ca, state=CaRolloverState.AWAITING_NEW_CA)
            .first()
        )
        if rollover is None:
            return None
        if ca.credential is None or ca.credential.certificate is None:
            msg = 'The replacement CA certificate is not available yet.'
            raise CaRolloverError(msg)

        certificate = ca.credential.certificate.get_certificate_serializer().as_crypto()
        try:
            basic_constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
            key_usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound as exc:
            msg = 'The replacement certificate is missing required CA extensions.'
            raise CaRolloverError(msg) from exc
        if not basic_constraints.ca or not key_usage.key_cert_sign or not key_usage.crl_sign:
            msg = 'The replacement certificate is not a valid issuing CA certificate.'
            raise CaRolloverError(msg)

        managed_key = ca.credential.managed_private_key
        if managed_key is None:
            msg = 'The replacement CA key is not managed by the configured crypto backend.'
            raise CaRolloverError(msg)
        public_key_der = certificate.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        certificate_key_fingerprint = hashes.Hash(hashes.SHA256())
        certificate_key_fingerprint.update(public_key_der)
        if certificate_key_fingerprint.finalize().hex().upper() != managed_key.public_key_fingerprint_sha256.upper():
            msg = 'The replacement certificate does not match the generated private key.'
            raise CaRolloverError(msg)

        ca.ca_type = CaModel.CaTypeChoice.LOCAL_PKCS11
        ca.remote_host = ''
        ca.remote_port = None
        ca.remote_path = ''
        ca.est_username = ''
        ca.cmp_sender_kid = None
        if ca.chain_truststore is None:
            ca.chain_truststore = CaModel._create_chain_truststore(ca)  # noqa: SLF001
        ca.save(
            update_fields=[
                'ca_type',
                'chain_truststore',
                'remote_host',
                'remote_port',
                'remote_path',
                'est_username',
                'cmp_sender_kid',
            ]
        )
        rollover.state = CaRolloverState.PLANNED
        rollover.save(update_fields=['state'])
        return rollover

    @staticmethod
    @transaction.atomic
    def execute_rollover(rollover: CaRolloverModel) -> None:
        """Start the rollover: transition from PLANNED to PREPARATION.

        :param rollover: The rollover to execute.
        :raises CaRolloverError: If the rollover cannot be started.
        """
        rollover.refresh_from_db(from_queryset=CaRolloverModel.objects.select_for_update())
        strategy = CaRolloverService.get_strategy(
            CaRolloverStrategyType(rollover.strategy_type),
        )

        try:
            rollover.start()
        except ValueError as exc:
            raise CaRolloverError(str(exc)) from exc

        strategy.on_start(rollover)

        rollover.schedule_transition_check()

        logger.info('Rollover %s started.', rollover.pk)

    @staticmethod
    def _spiffe_domains(rollover: CaRolloverModel) -> list[DomainModel]:
        domains = list(
            rollover.old_issuing_ca.domains.filter(Q(spiffe_enabled=True) | Q(spiffe_bundle_enabled=True)).order_by(
                'unique_name'
            )
        )
        if domains and rollover.new_issuing_ca is not None:
            try:
                if root_anchor(rollover.old_issuing_ca) == root_anchor(rollover.new_issuing_ca):
                    return []
            except ValueError as exc:
                raise CaRolloverError(str(exc)) from exc
        return domains

    @staticmethod
    def managed_spiffe_consumer_assignments(
        domains: list[DomainModel], *, include_inactive: bool = False
    ) -> list[AgentAssignedProfile]:
        """Resolve SPIFFE workflows per device, optionally including inactive rows for display."""
        from agents.models import AgentAssignedProfile  # noqa: PLC0415
        from pki.models import IssuedCredentialModel, SpiffeIdentityAssignmentModel  # noqa: PLC0415

        enabled = SpiffeIdentityAssignmentModel.objects.filter(
            enabled=True, device__domain__in=domains, trust_domain=F('device__domain__unique_name')
        )
        issued = IssuedCredentialModel.objects.filter(
            domain__in=domains,
            device__domain=F('domain'),
            credential__certificate__not_valid_after__gt=timezone.now(),
            credential__certificate__revoked_certificate__isnull=True,
            credential__certificate__subject_alternative_name_extension__subject_alt_name__uniform_resource_identifiers__value__startswith='spiffe://',
        )
        consumers = {
            (device_id, name)
            for records in (enabled, issued)
            for device_id, unique_name, display_name in records.values_list(
                'device_id', 'certificate_profile__unique_name', 'certificate_profile__display_name'
            )
            for name in (unique_name, display_name)
            if name
        }
        assignments = (
            AgentAssignedProfile.objects.filter(agent__device__domain__in=domains)
            .select_related('workflow_definition', 'agent__device__domain')
            .defer('workflow_definition__secrets')
            .order_by('agent__device__common_name', 'workflow_definition__name')
        )
        if not include_inactive:
            assignments = assignments.filter(enabled=True, agent__is_active=True, workflow_definition__is_active=True)
        return [
            assignment
            for assignment in assignments
            if (name := assignment.workflow_definition.certificate_profile_name()) in _SPIFFE_PROFILE_NAMES
            or (assignment.agent.device_id, name) in consumers
        ]

    @staticmethod
    def missing_managed_spiffe_consumer_acks(domains: list[DomainModel]) -> list[str]:
        """Return managed assignments missing the exact published sequence."""
        missing: list[str] = []
        for assignment in CaRolloverService.managed_spiffe_consumer_assignments(domains):
            device = assignment.agent.device
            if device is None or device.domain is None:
                continue
            domain = device.domain
            reported = assignment.last_trust_bundle_sequences.get(domain.unique_name)
            if reported != domain.margo_bundle_sequence or isinstance(reported, bool):
                missing.append(f'{device.common_name} ({assignment.workflow_definition.name})')
        return missing

    @staticmethod
    def get_transition_gates(rollover: CaRolloverModel, *, include_consumers: bool = True) -> dict[str, object]:
        """Return the switch-stage checks visible to operators and the scheduler."""
        domains = CaRolloverService._spiffe_domains(rollover)
        wait = timedelta(seconds=3 * settings.TRUSTPOINT_MARGO_REFRESH_HINT)
        published = [
            domain.bundle_published_at
            for domain in domains
            if domain.bundle_available
            and domain.bundle_published_at
            and rollover.started_at
            and domain.bundle_published_at >= rollover.started_at
        ]
        ready_at = max(published) + wait if published and len(published) == len(domains) else None
        wait_ready = not domains or (ready_at is not None and timezone.now() >= ready_at)
        missing: list[str] | None = []
        if domains:
            missing = CaRolloverService.missing_managed_spiffe_consumer_acks(domains) if include_consumers else None
        unmanaged_confirmed = rollover.unmanaged_consumers_confirmed_at is not None
        return {
            'spiffe_managed': bool(domains),
            'wait': wait,
            'ready_at': ready_at,
            'wait_ready': wait_ready,
            'missing_managed_consumers': missing,
            'unmanaged_confirmed': unmanaged_confirmed,
            'unmanaged_confirmed_at': rollover.unmanaged_consumers_confirmed_at,
            'unmanaged_confirmed_by': rollover.unmanaged_consumers_confirmed_by_id,
            'ready': wait_ready and missing == [] and (unmanaged_confirmed or not domains),
        }

    @staticmethod
    @transaction.atomic
    def confirm_unmanaged_consumers(
        rollover: CaRolloverModel,
        *,
        actor: TrustpointUser | AnonymousUser | None = None,
    ) -> CaRolloverModel:
        """Record that an operator reviewed and accepted unmanaged trust consumers."""
        rollover.refresh_from_db(from_queryset=CaRolloverModel.objects.select_for_update())
        if rollover.state != CaRolloverState.PREPARATION:
            msg = f'Cannot confirm consumers for rollover in state {rollover.get_state_display()}.'
            raise CaRolloverError(msg)
        rollover.unmanaged_consumers_confirmed_at = timezone.now()
        confirmed_by = (
            cast('TrustpointUser | None', actor)
            if actor is not None and getattr(actor, 'is_authenticated', False)
            else None
        )
        rollover.unmanaged_consumers_confirmed_by = confirmed_by
        rollover.save(update_fields=['unmanaged_consumers_confirmed_at', 'unmanaged_consumers_confirmed_by'])
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.CA_ROLLOVER_CONSUMERS_CONFIRMED,
            target=rollover,
            target_display=f'CA Rollover: {rollover.old_issuing_ca} → {rollover.new_issuing_ca}',
            actor=confirmed_by,
        )
        return rollover

    @staticmethod
    @transaction.atomic
    def transition_rollover(rollover: CaRolloverModel) -> None:
        """Switch issuance after the SPIFFE preparation gates have passed."""
        rollover.refresh_from_db(from_queryset=CaRolloverModel.objects.select_for_update())
        gates = CaRolloverService.get_transition_gates(rollover)
        if gates['spiffe_managed']:
            if not gates['wait_ready']:
                ready_at = gates['ready_at']
                if ready_at is None:
                    msg = 'Waiting for publication of the prepared SPIFFE trust bundle in every affected domain.'
                    raise TransitionPendingError(msg)
                msg = (
                    'Cannot transition rollover until the new trust bundle has been published for at least '
                    f'three refresh hints (ready at: {ready_at}).'
                )
                raise TransitionPendingError(msg)
            missing = cast('list[str]', gates['missing_managed_consumers'])
            if missing:
                msg = (
                    'Cannot transition rollover until every managed SPIFFE consumer acknowledges the new '
                    f'trust bundle. Missing: {", ".join(missing)}.'
                )
                raise TransitionPendingError(msg)
            if not gates['unmanaged_confirmed']:
                msg = 'Cannot transition rollover until unmanaged trust consumers have been confirmed by an operator.'
                raise TransitionPendingError(msg)
        rollover.transition_to_transition()

    @staticmethod
    @transaction.atomic
    def finalize_rollover(
        rollover: CaRolloverModel,
        *,
        emergency_reason: str = '',
        actor: TrustpointUser | AnonymousUser | None = None,
    ) -> None:
        """Complete the rollover.

        :param rollover: The rollover to finalize.
        :param emergency_reason: Audited reason allowing removal with unexpired SVID dependencies.
        :param actor: User triggering the finalization, used for emergency audit.
        :raises CaRolloverError: If the rollover cannot be completed.
        """
        rollover.refresh_from_db(from_queryset=CaRolloverModel.objects.select_for_update())
        strategy = CaRolloverService.get_strategy(
            CaRolloverStrategyType(rollover.strategy_type),
        )

        missing_trustlists = rollover.missing_trustlist_devices()
        if missing_trustlists:
            msg = (
                'Cannot finalize rollover until every GDS Push device received both the old and new '
                f'CA TrustLists. Missing: {", ".join(missing_trustlists)}.'
            )
            raise CaRolloverError(msg)

        missing_certificates = rollover.missing_certificate_devices()
        if missing_certificates:
            msg = (
                'Cannot finalize rollover until every GDS Push device has replaced its server certificate '
                f'with the new CA. Missing: {", ".join(missing_certificates)}.'
            )
            raise CaRolloverError(msg)

        spiffe_dependencies = CaRolloverService.get_unexpired_spiffe_dependencies(rollover)
        if spiffe_dependencies:
            reason = emergency_reason.strip()
            if not reason:
                latest = spiffe_dependencies[0]['not_after']
                holders = ', '.join(sorted({str(item['holder']) for item in spiffe_dependencies}))
                msg = (
                    f'Cannot finalize rollover while {len(spiffe_dependencies)} unexpired SPIFFE SVID(s) still '
                    f'chain only to the retiring root. Latest expiry: {latest}; holders: {holders}. '
                    'Provide an audited emergency reason to remove the old root early.'
                )
                raise RolloverBlockedError(msg)
            rollover.emergency_removal_at = timezone.now()
            emergency_by = (
                cast('TrustpointUser | None', actor)
                if actor is not None and getattr(actor, 'is_authenticated', False)
                else None
            )
            rollover.emergency_removal_by = emergency_by
            rollover.emergency_removal_reason = reason
            rollover.save(update_fields=['emergency_removal_at', 'emergency_removal_by', 'emergency_removal_reason'])
            AuditLog.create_entry(
                operation_type=AuditLog.OperationType.CA_ROLLOVER_EMERGENCY_REMOVAL,
                target=rollover,
                target_display=f'CA Rollover: {rollover.old_issuing_ca} → {rollover.new_issuing_ca}',
                actor=emergency_by,
                details={'reason': reason, 'unexpired_spiffe_dependencies': len(spiffe_dependencies)},
            )

        try:
            rollover.complete()
        except ValueError as exc:
            raise CaRolloverError(str(exc)) from exc

        strategy.on_complete(rollover)
        logger.info('Rollover %s completed.', rollover.pk)

    @staticmethod
    def get_unexpired_spiffe_dependencies(rollover: CaRolloverModel) -> list[dict[str, object]]:
        """Return unexpired SPIFFE SVIDs issued under domains using the old CA.

        Returns an empty list when the old and replacement CAs share the same root,
        because completing the rollover keeps that root in the published bundle.
        """
        replacement = rollover.new_issuing_ca
        if replacement is None:
            return []
        from pki.models import IssuedCredentialModel, RemoteIssuedCredentialModel  # noqa: PLC0415

        domain_ids = rollover.old_issuing_ca.domains.values_list('pk', flat=True)
        now = timezone.now()
        uri_field = (
            'credential__certificate__subject_alternative_name_extension__subject_alt_name__'
            'uniform_resource_identifiers__value'
        )
        querysets = [
            model.objects.filter(
                domain_id__in=domain_ids,
                credential__certificate__not_valid_after__gt=now,
                credential__certificate__revoked_certificate__isnull=True,
            )
            .annotate(spiffe_uri=F(uri_field))
            .filter(spiffe_uri__startswith='spiffe://')
            .select_related('credential__certificate', 'device')
            for model in (IssuedCredentialModel, RemoteIssuedCredentialModel)
        ]
        if not any(queryset.exists() for queryset in querysets):
            return []
        try:
            if root_anchor(rollover.old_issuing_ca) == root_anchor(replacement):
                return []
            old_ca = rollover.old_issuing_ca.get_certificate()
            new_ca = replacement.get_certificate()
        except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension, UnsupportedAlgorithm) as exc:
            msg = f'Cannot verify SPIFFE trust anchors for rollover: {exc}'
            raise CaRolloverError(msg) from exc
        if old_ca is None or new_ca is None:
            msg = 'Missing CA certificate for SPIFFE rollover.'
            raise CaRolloverError(msg)
        dependencies: list[dict[str, object]] = []
        seen_certificates: set[int] = set()
        for queryset in querysets:
            for credential in queryset:
                certificate_model = credential.credential.certificate
                if certificate_model is None or certificate_model.pk in seen_certificates:
                    continue
                certificate = certificate_model.get_certificate_serializer().as_crypto()
                if is_issued_by(certificate, new_ca) or not is_issued_by(certificate, old_ca):
                    continue
                seen_certificates.add(certificate_model.pk)
                holder = credential.device if credential.device is not None else None
                dependencies.append(
                    {
                        'holder': holder.common_name if holder is not None else credential.common_name,
                        'spiffe_id': credential.spiffe_uri,
                        'not_after': certificate_model.not_valid_after,
                    }
                )
        dependencies.sort(key=lambda item: cast('datetime', item['not_after']), reverse=True)
        return dependencies

    @staticmethod
    @transaction.atomic
    def cancel_rollover(rollover: CaRolloverModel) -> None:
        """Cancel the rollover.

        :param rollover: The rollover to cancel.
        :raises CaRolloverError: If the rollover cannot be cancelled.
        """
        rollover.refresh_from_db(from_queryset=CaRolloverModel.objects.select_for_update())
        strategy = CaRolloverService.get_strategy(
            CaRolloverStrategyType(rollover.strategy_type),
        )

        try:
            rollover.cancel()
        except ValueError as exc:
            raise CaRolloverError(str(exc)) from exc

        strategy.on_cancel(rollover)
        logger.info('Rollover %s cancelled.', rollover.pk)

    @staticmethod
    def get_active_rollover(issuing_ca: CaModel) -> CaRolloverModel | None:
        """Return the active rollover for the given Issuing CA, if any.

        :param issuing_ca: The Issuing CA to check.
        :returns: The active CaRolloverModel or None.
        """
        return CaRolloverModel.objects.filter(
            old_issuing_ca=issuing_ca,
            state__in=[
                CaRolloverState.PLANNED,
                CaRolloverState.AWAITING_NEW_CA,
                CaRolloverState.PREPARATION,
                CaRolloverState.TRANSITION,
            ],
        ).first()

    @staticmethod
    def get_acceptable_issuer_cas(domain: object) -> list[CaModel]:
        """Return the domain CA plus old/new CAs from active or completed rollovers."""
        issuing_ca = getattr(domain, 'issuing_ca', None)
        if issuing_ca is None:
            return []
        cas: list[CaModel] = [issuing_ca]
        rollover = CaRolloverService.get_active_rollover(issuing_ca)
        if rollover is not None and rollover.new_issuing_ca is not None:
            cas.append(rollover.new_issuing_ca)
        completed_rollovers = (
            CaRolloverModel.objects.filter(state=CaRolloverState.COMPLETED)
            .filter(Q(old_issuing_ca=issuing_ca) | Q(new_issuing_ca=issuing_ca))
            .select_related('old_issuing_ca', 'new_issuing_ca')
        )
        for completed in completed_rollovers:
            cas.append(completed.old_issuing_ca)
            if completed.new_issuing_ca is not None:
                cas.append(completed.new_issuing_ca)
        return list(dict.fromkeys(cas))

    @staticmethod
    def is_certificate_issued_by_domain_or_rollover_ca(domain: object, certificate: x509.Certificate) -> bool:
        """Return whether a certificate was issued by the domain CA or a rollover CA."""
        for ca in CaRolloverService.get_acceptable_issuer_cas(domain):
            credential = ca.get_credential()
            if credential is None:
                continue
            try:
                certificate.verify_directly_issued_by(credential.get_certificate())
            except (InvalidSignature, TypeError, ValueError):
                continue
            return True
        return False

    @staticmethod
    def get_rollovers_distributing_trust(issuing_ca_ids: set[int]) -> dict[int, CaRolloverModel]:
        """Return rollovers publishing both CA chains, keyed by old CA id."""
        if not issuing_ca_ids:
            return {}
        rollovers = (
            CaRolloverModel.objects.filter(
                old_issuing_ca_id__in=issuing_ca_ids,
                state__in=(CaRolloverState.PREPARATION, CaRolloverState.TRANSITION),
            )
            .select_related('new_issuing_ca__credential')
            .order_by('pk')
        )
        return {rollover.old_issuing_ca_id: rollover for rollover in rollovers}

    @staticmethod
    def get_rollover_history(issuing_ca: CaModel) -> QuerySet[CaRolloverModel]:
        """Return completed/cancelled rollovers involving the given CA.

        :param issuing_ca: The Issuing CA to look up.
        :returns: QuerySet of CaRolloverModel instances.
        """
        return CaRolloverModel.objects.filter(
            Q(old_issuing_ca=issuing_ca) | Q(new_issuing_ca=issuing_ca),
            state__in=[CaRolloverState.COMPLETED, CaRolloverState.CANCELLED],
        ).order_by('-planned_at')

    @staticmethod
    def has_completed_rollover(issuing_ca: CaModel) -> bool:
        """Return True if the given Issuing CA already has a completed rollover.

        :param issuing_ca: The Issuing CA to check.
        :returns: True if a completed rollover exists for this CA as the old CA.
        """
        return CaRolloverModel.objects.filter(
            old_issuing_ca=issuing_ca,
            state=CaRolloverState.COMPLETED,
        ).exists()
