# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the CaRolloverService."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest
from django.core.management import call_command
from django.utils import timezone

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
