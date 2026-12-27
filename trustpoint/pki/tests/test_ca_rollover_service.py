# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the CaRolloverService."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest
from django.core.management import call_command
from django.utils import timezone

from agents.models import AgentAssignedProfile, AgentProfileDefinition, TrustpointAgent
from management.models import AuditLog
from pki.models import CaModel, CertificateModel, CertificateProfileModel, SpiffeIdentityAssignmentModel
from pki.models.ca_rollover import CaRolloverModel, CaRolloverState, CaRolloverStrategyType
from pki.services.ca_rollover import CaRolloverError, CaRolloverService
from pki.tests.credential_helpers import issue_test_credential


class TestCaRolloverServicePlan:
    """Test CaRolloverService.plan_rollover."""

    @pytest.mark.parametrize('ca_type', [CaModel.CaTypeChoice.LOCAL_PKCS11, CaModel.CaTypeChoice.SELF_SIGNED])
    def test_plan_rollover_import_ca(self, issuing_ca_model, second_issuing_ca_model, ca_type):
        """Test planning a rollover with import_ca strategy."""
        issuing_ca_model.ca_type = ca_type
        issuing_ca_model.save(update_fields=['ca_type'])
        # Ensure the import_ca strategy is registered
        import pki.rollover.import_ca  # noqa: F401

        form = MagicMock()
        form.is_valid.return_value = True
        form.cleaned_data = {
            'transition_scheduled_at': None,
            'notes': 'Test rollover',
        }
        form.new_issuing_ca = second_issuing_ca_model

        # Mock create_new_ca to return the new CA directly
        from pki.rollover.registry import rollover_registry

        strategy = rollover_registry.get(CaRolloverStrategyType.IMPORT_CA)
        original_create = strategy.create_new_ca
        strategy.create_new_ca = MagicMock(return_value=second_issuing_ca_model)

        try:
            rollover = CaRolloverService.plan_rollover(
                old_ca=issuing_ca_model,
                strategy_type=CaRolloverStrategyType.IMPORT_CA,
                form=form,
            )
            assert rollover.state == CaRolloverState.PLANNED
            assert rollover.old_issuing_ca == issuing_ca_model
            assert rollover.new_issuing_ca == second_issuing_ca_model
            assert rollover.strategy_type == CaRolloverStrategyType.IMPORT_CA
            assert rollover.notes == 'Test rollover'
        finally:
            strategy.create_new_ca = original_create

    def test_plan_rollover_rejects_management_role(self, issuing_ca_model: CaModel) -> None:
        """A management CA must not be rolled over into an issuing-role replacement."""
        issuing_ca_model.ca_role = CaModel.CaRole.MANAGEMENT
        issuing_ca_model.save(update_fields=['ca_role'])

        with pytest.raises(CaRolloverError, match='Issuing role'):
            CaRolloverService.plan_rollover(
                old_ca=issuing_ca_model,
                strategy_type=CaRolloverStrategyType.IMPORT_CA,
                form=MagicMock(),
            )

    def test_plan_rollover_prevents_duplicate(self, issuing_ca_model, second_issuing_ca_model):
        """Test that planning a second active rollover raises an error."""
        import pki.rollover.import_ca  # noqa: F401

        CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )

        form = MagicMock()
        form.cleaned_data = {'transition_scheduled_at': None, 'notes': ''}

        with pytest.raises(CaRolloverError, match='already has an active rollover'):
            CaRolloverService.plan_rollover(
                old_ca=issuing_ca_model,
                strategy_type=CaRolloverStrategyType.IMPORT_CA,
                form=form,
            )

    def test_plan_rollover_awaits_certificate(self, issuing_ca_model, second_issuing_ca_model):
        """A strategy may keep its provisional CA in AWAITING_NEW_CA."""
        form = MagicMock()
        form.cleaned_data = {'transition_scheduled_at': None, 'notes': ''}
        strategy = MagicMock()
        strategy.create_new_ca.return_value = second_issuing_ca_model
        strategy.awaits_new_ca_certificate = True

        with patch.object(CaRolloverService, 'get_strategy', return_value=strategy):
            rollover = CaRolloverService.plan_rollover(
                old_ca=issuing_ca_model,
                strategy_type=CaRolloverStrategyType.GENERATE_KEYPAIR,
                form=form,
            )

        assert rollover.state == CaRolloverState.AWAITING_NEW_CA

    def test_complete_awaiting_rollover(self, issuing_ca_model, second_issuing_ca_model):
        """A valid managed certificate moves an awaiting rollover to PLANNED."""
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.AWAITING_NEW_CA,
            strategy_type=CaRolloverStrategyType.GENERATE_KEYPAIR,
        )

        completed = CaRolloverService.complete_awaiting_rollover_for_ca(second_issuing_ca_model)

        assert completed is not None
        rollover.refresh_from_db()
        assert rollover.state == CaRolloverState.PLANNED
        second_issuing_ca_model.refresh_from_db()
        assert second_issuing_ca_model.ca_type == second_issuing_ca_model.CaTypeChoice.LOCAL_PKCS11

    def test_plan_rollover_blocked_after_completed(self, issuing_ca_model, second_issuing_ca_model):
        """Test that planning a rollover is blocked if a completed rollover exists."""
        import pki.rollover.import_ca  # noqa: F401

        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.transition_to_transition()
        rollover.complete()

        form = MagicMock()
        form.cleaned_data = {'transition_scheduled_at': None, 'notes': ''}

        with pytest.raises(CaRolloverError, match='has already been rolled over'):
            CaRolloverService.plan_rollover(
                old_ca=issuing_ca_model,
                strategy_type=CaRolloverStrategyType.IMPORT_CA,
                form=form,
            )


class TestCaRolloverServiceExecute:
    """Test CaRolloverService.execute_rollover."""

    def test_execute_rollover(self, issuing_ca_model, second_issuing_ca_model):
        """Test executing a planned rollover."""
        import pki.rollover.import_ca  # noqa: F401

        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )

        CaRolloverService.execute_rollover(rollover)
        rollover.refresh_from_db()
        assert rollover.state == CaRolloverState.PREPARATION
        assert rollover.started_at is not None

    def test_execute_wrong_state(self, issuing_ca_model, second_issuing_ca_model):
        """Test that executing from PREPARATION raises an error."""
        import pki.rollover.import_ca  # noqa: F401

        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()

        with pytest.raises(CaRolloverError):
            CaRolloverService.execute_rollover(rollover)


class TestCaRolloverServiceFinalize:
    """Test CaRolloverService.finalize_rollover."""

    def test_finalize_rollover(self, issuing_ca_model, second_issuing_ca_model):
        """Test finalizing an in-progress rollover."""
        import pki.rollover.import_ca  # noqa: F401

        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.transition_to_transition()

        CaRolloverService.finalize_rollover(rollover)
        rollover.refresh_from_db()
        assert rollover.state == CaRolloverState.COMPLETED

        # Import strategy deactivates old CA on complete
        issuing_ca_model.refresh_from_db()
        assert issuing_ca_model.is_active is False

    def test_finalize_requires_both_trustlists_on_every_gds_device(self, issuing_ca_model, second_issuing_ca_model):
        """Refuse finalization until every GDS Push device received both CA TrustLists."""
        import pki.rollover.import_ca  # noqa: F401
        from devices.models import DeviceModel
        from onboarding.models import OnboardingConfigModel, OnboardingPkiProtocol, OnboardingProtocol
        from pki.models.ca_rollover import CaRolloverTrustlistDeployment
        from pki.models.domain import DomainModel

        domain = DomainModel.objects.create(unique_name='rollover_gate_domain', issuing_ca=issuing_ca_model)
        onboarding = OnboardingConfigModel(onboarding_protocol=OnboardingProtocol.OPC_GDS_PUSH)
        onboarding.add_pki_protocol(OnboardingPkiProtocol.OPC_GDS_PUSH)
        onboarding.save()
        device = DeviceModel.objects.create(
            common_name='rollover-gate-device',
            device_type=DeviceModel.DeviceType.OPC_UA_GDS_PUSH,
            domain=domain,
            onboarding_config=onboarding,
            ip_address='127.0.0.1',
        )
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.transition_to_transition()

        with pytest.raises(CaRolloverError, match='rollover-gate-device'):
            CaRolloverService.finalize_rollover(rollover)

        deployment = CaRolloverTrustlistDeployment.objects.create(rollover=rollover, device=device)
        with pytest.raises(CaRolloverError, match='server certificate'):
            CaRolloverService.finalize_rollover(rollover)

        deployment.certificate_replaced_at = timezone.now()
        deployment.save(update_fields=['certificate_replaced_at'])
        CaRolloverService.finalize_rollover(rollover)
        rollover.refresh_from_db()
        assert rollover.state == CaRolloverState.COMPLETED

    def test_finalize_rollover_reassigns_domains(self, issuing_ca_model, second_issuing_ca_model):
        """Test that finalizing a rollover reassigns domains from old CA to new CA."""
        import pki.rollover.import_ca  # noqa: F401

        from pki.models.domain import DomainModel

        domain = DomainModel.objects.create(
            unique_name='test_rollover_domain',
            issuing_ca=issuing_ca_model,
            is_active=True,
        )

        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.transition_to_transition()

        CaRolloverService.finalize_rollover(rollover)

        domain.refresh_from_db()
        assert domain.issuing_ca == second_issuing_ca_model

    def test_finalize_blocks_until_unexpired_spiffe_svid_expires(
        self,
        domain_instance: dict[str, object],
        device_instance: dict[str, object],
        second_issuing_ca_model: CaModel,
    ) -> None:
        """Completion is blocked while an unexpired SPIFFE SVID depends on the retiring root."""
        import pki.rollover.import_ca  # noqa: F401

        domain = domain_instance['domain']
        device = device_instance['device']
        old_ca = domain_instance['issuing_ca']
        domain.spiffe_enabled = True
        domain.save()
        call_command('create_default_cert_profiles')
        profile = CertificateProfileModel.objects.get(unique_name='spiffe_x509_svid')
        assignment = SpiffeIdentityAssignmentModel.objects.create(
            device=device,
            trust_domain=domain.unique_name,
            path='gateway/gateway-01',
            certificate_profile=profile,
        )
        credential = issue_test_credential(device, 'spiffe_x509_svid')
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=old_ca,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.transition_to_transition()

        renewed = issue_test_credential(device, 'spiffe_x509_svid')
        renewed.credential.get_certificate().verify_directly_issued_by(second_issuing_ca_model.get_certificate())
        with (
            patch('pki.services.ca_rollover.root_anchor', side_effect=ValueError('ambiguous chain')),
            pytest.raises(CaRolloverError, match='ambiguous chain'),
        ):
            CaRolloverService.finalize_rollover(rollover)
        with pytest.raises(CaRolloverError, match='unexpired SPIFFE'):
            CaRolloverService.finalize_rollover(rollover)
        dependencies = CaRolloverService.get_unexpired_spiffe_dependencies(rollover)
        assert len(dependencies) == 1
        assert dependencies[0]['spiffe_id'] == assignment.spiffe_id
        assert dependencies[0]['holder'] == device.common_name

        CertificateModel.objects.filter(pk=credential.credential.certificate.pk).update(
            not_valid_after=timezone.now() - timedelta(seconds=1)
        )
        CaRolloverService.finalize_rollover(rollover)
        rollover.refresh_from_db()
        assert rollover.state == CaRolloverState.COMPLETED

    def test_shared_root_needs_no_new_sequence(self, domain_instance, second_issuing_ca_model):
        """An unchanged trust anchor does not need distribution."""
        from pki.services.trust_bundle import publish_bundle

        domain = domain_instance['domain']
        domain.spiffe_bundle_enabled = True
        domain.save()
        prior = publish_bundle(domain)
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=domain.issuing_ca,
            new_issuing_ca=second_issuing_ca_model,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        root = domain.issuing_ca.get_certificate()
        with (
            patch('pki.services.trust_bundle.root_anchor', return_value=root),
            patch('pki.services.ca_rollover.root_anchor', return_value=root),
        ):
            rollover.start()
            assert publish_bundle(domain)['spiffe_sequence'] == prior['spiffe_sequence']
            CaRolloverService.transition_rollover(rollover)
        assert rollover.state == CaRolloverState.TRANSITION

    def test_late_publication_starts_a_fresh_wait(self, domain_instance, second_issuing_ca_model):
        """Time before the prepared bundle is available cannot count towards cutover."""
        from pki.services.trust_bundle import publish_bundle

        domain = domain_instance['domain']
        domain.spiffe_enabled = True
        domain.save()
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=domain.issuing_ca,
            new_issuing_ca=second_issuing_ca_model,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.started_at = timezone.now() - timedelta(days=1)
        rollover.save(update_fields=['started_at'])
        with pytest.raises(CaRolloverError, match='Waiting for publication'):
            CaRolloverService.transition_rollover(rollover)
        domain.spiffe_bundle_enabled = True
        domain.save(update_fields=['spiffe_bundle_enabled'])
        publish_bundle(domain)
        gates = CaRolloverService.get_transition_gates(rollover)
        assert not gates['wait_ready']
        assert gates['ready_at'] > timezone.now()

    def test_transition_gates_wait_acknowledgements_and_unmanaged_confirmation(
        self,
        domain_instance: dict[str, object],
        device_instance: dict[str, object],
        second_issuing_ca_model: CaModel,
    ) -> None:
        """SPIFFE rollovers wait for the refresh window, managed acks, and operator confirmation."""
        import pki.rollover.import_ca  # noqa: F401

        domain = domain_instance['domain']
        device = device_instance['device']
        old_ca = domain_instance['issuing_ca']
        domain.spiffe_enabled = True
        domain.spiffe_bundle_enabled = True
        domain.save()
        call_command('create_default_cert_profiles')
        profile = CertificateProfileModel.objects.get(unique_name='spiffe_x509_svid')
        SpiffeIdentityAssignmentModel.objects.create(
            device=device,
            trust_domain=domain.unique_name,
            path='gateway/gateway-01',
            certificate_profile=profile,
        )
        agent = TrustpointAgent.objects.create(agent_id='rollover-agent', device=device, is_active=True)
        definition = AgentProfileDefinition.objects.create(
            name='Rollover SPIFFE',
            profile={
                'metadata': {'agent_type': '1-to-1', 'version': '1.0'},
                'device': {'vendor': 'TestVendor'},
                'certificate_request': {'certificate_profile': 'spiffe_x509_svid', 'path': '/enroll/'},
                'steps': [],
            },
            is_active=True,
        )
        assignment = AgentAssignedProfile.objects.create(
            agent=agent,
            workflow_definition=definition,
            enabled=True,
        )
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=old_ca,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        assert rollover.baseline_bundle_sequences == {domain.unique_name: 0}
        assert not CaRolloverService.get_transition_gates(rollover)['wait_ready']

        with pytest.raises(CaRolloverError, match='three refresh hints'):
            CaRolloverService.transition_rollover(rollover)
        CaRolloverModel.objects.filter(pk=rollover.pk).update(
            started_at=timezone.now() - timedelta(hours=4),
        )
        rollover.refresh_from_db()
        domain.refresh_from_db()
        assert domain.margo_bundle_sequence == 1
        assert domain.bundle_published_at >= rollover.started_at
        assert not CaRolloverService.get_transition_gates(rollover)['wait_ready']
        type(domain).objects.filter(pk=domain.pk).update(bundle_published_at=rollover.started_at)
        with pytest.raises(CaRolloverError, match='managed SPIFFE consumer'):
            CaRolloverService.transition_rollover(rollover)

        assignment.last_trust_bundle_sequences = {domain.unique_name: 50}
        assignment.save(update_fields=['last_trust_bundle_sequences'])
        with pytest.raises(CaRolloverError, match='managed SPIFFE consumer'):
            CaRolloverService.transition_rollover(rollover)
        assignment.last_trust_bundle_sequences = {domain.unique_name: 1}
        assignment.save(update_fields=['last_trust_bundle_sequences'])
        with pytest.raises(CaRolloverError, match='unmanaged trust consumers'):
            CaRolloverService.transition_rollover(rollover)

        from django_q.models import Schedule
        from pki.tasks import check_rollover_transition

        rollover.transition_scheduled_at = timezone.now() - timedelta(minutes=1)
        rollover.save(update_fields=['transition_scheduled_at'])
        check_rollover_transition(rollover.pk)
        assert Schedule.objects.get(name=f'rollover_transition_check_{rollover.pk}').next_run > timezone.now()
        CaRolloverService.confirm_unmanaged_consumers(rollover)
        CaRolloverService.transition_rollover(rollover)
        rollover.refresh_from_db()
        assert rollover.state == CaRolloverState.TRANSITION
        assert AuditLog.objects.filter(
            operation_type=AuditLog.OperationType.CA_ROLLOVER_CONSUMERS_CONFIRMED,
            target_object_id=str(rollover.pk),
        ).exists()

    def test_emergency_finalize_audits_early_root_removal(
        self,
        domain_instance: dict[str, object],
        device_instance: dict[str, object],
        second_issuing_ca_model: CaModel,
    ) -> None:
        """Emergency completion records a reason and audit event despite unexpired SVIDs."""
        import pki.rollover.import_ca  # noqa: F401

        domain = domain_instance['domain']
        device = device_instance['device']
        old_ca = domain_instance['issuing_ca']
        domain.spiffe_enabled = True
        domain.save()
        call_command('create_default_cert_profiles')
        profile = CertificateProfileModel.objects.get(unique_name='spiffe_x509_svid')
        SpiffeIdentityAssignmentModel.objects.create(
            device=device,
            trust_domain=domain.unique_name,
            path='gateway/gateway-01',
            certificate_profile=profile,
        )
        issue_test_credential(device, 'spiffe_x509_svid')
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=old_ca,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.transition_to_transition()

        CaRolloverService.finalize_rollover(rollover, emergency_reason='old root compromised')
        rollover.refresh_from_db()
        assert rollover.state == CaRolloverState.COMPLETED
        assert rollover.emergency_removal_reason == 'old root compromised'
        assert rollover.emergency_removal_at is not None
        assert AuditLog.objects.filter(
            operation_type=AuditLog.OperationType.CA_ROLLOVER_EMERGENCY_REMOVAL,
            target_object_id=str(rollover.pk),
        ).exists()

    def test_finalize_wrong_state(self, issuing_ca_model, second_issuing_ca_model):
        """Test that finalizing from PLANNED raises an error."""
        import pki.rollover.import_ca  # noqa: F401

        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )

        with pytest.raises(CaRolloverError):
            CaRolloverService.finalize_rollover(rollover)


class TestCaRolloverServiceCancel:
    """Test CaRolloverService.cancel_rollover."""

    def test_cancel_rollover(self, issuing_ca_model, second_issuing_ca_model):
        """Test cancelling a planned rollover."""
        import pki.rollover.import_ca  # noqa: F401

        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )

        CaRolloverService.cancel_rollover(rollover)
        rollover.refresh_from_db()
        assert rollover.state == CaRolloverState.CANCELLED

    def test_cancel_from_completed_raises(self, issuing_ca_model, second_issuing_ca_model):
        """Test that cancelling a completed rollover raises an error."""
        import pki.rollover.import_ca  # noqa: F401

        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.transition_to_transition()
        rollover.complete()

        with pytest.raises(CaRolloverError):
            CaRolloverService.cancel_rollover(rollover)


class TestCaRolloverServiceQueries:
    """Test CaRolloverService query methods."""

    def test_get_active_rollover(self, issuing_ca_model, second_issuing_ca_model):
        """Test retrieving the active rollover for a CA."""
        assert CaRolloverService.get_active_rollover(issuing_ca_model) is None

        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )

        active = CaRolloverService.get_active_rollover(issuing_ca_model)
        assert active is not None
        assert active.pk == rollover.pk

    def test_get_active_rollover_excludes_completed(self, issuing_ca_model, second_issuing_ca_model):
        """Test that completed rollovers are not returned as active."""
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.transition_to_transition()
        rollover.complete()

        assert CaRolloverService.get_active_rollover(issuing_ca_model) is None

    def test_get_rollover_history(self, issuing_ca_model, second_issuing_ca_model):
        """Test retrieving rollover history for a CA."""
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.transition_to_transition()
        rollover.complete()

        history = CaRolloverService.get_rollover_history(issuing_ca_model)
        assert history.count() == 1
        assert history.first().pk == rollover.pk

    def test_has_completed_rollover(self, issuing_ca_model, second_issuing_ca_model):
        """Test that has_completed_rollover returns True after a completed rollover."""
        assert CaRolloverService.has_completed_rollover(issuing_ca_model) is False

        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        rollover.transition_to_transition()
        rollover.complete()

        assert CaRolloverService.has_completed_rollover(issuing_ca_model) is True

    def test_has_completed_rollover_cancelled_does_not_count(self, issuing_ca_model, second_issuing_ca_model):
        """Test that a cancelled rollover does not count as completed."""
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.cancel()

        assert CaRolloverService.has_completed_rollover(issuing_ca_model) is False


class TestCaRolloverServiceStrategy:
    """Test strategy resolution."""

    def test_get_available_strategies(self):
        """Test that at least the import strategy is available."""
        import pki.rollover.import_ca  # noqa: F401

        strategies = CaRolloverService.get_available_strategies()
        assert len(strategies) >= 1
        types = [s[0] for s in strategies]
        assert CaRolloverStrategyType.IMPORT_CA in types

    def test_get_unregistered_strategy_raises(self):
        """Test that getting an unregistered strategy raises an error."""
        # remote_ca is not registered by default
        with pytest.raises(CaRolloverError, match='No rollover strategy registered'):
            CaRolloverService.get_strategy(CaRolloverStrategyType.REMOTE_CA)
