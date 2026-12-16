# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for CA rollover background tasks."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

import pytest
from django.utils import timezone
from django_q.models import Schedule

from management.models import AuditLog
from pki.models import CertificateModel
from pki.models.ca_rollover import CaRolloverModel, CaRolloverState, CaRolloverStrategyType
from pki.tasks import check_rollover_transition


class TestCheckRolloverTransition:
    """Test the check_rollover_transition background task."""

    @pytest.fixture
    def rollover_in_preparation(self, issuing_ca_model, second_issuing_ca_model):
        """Create a rollover in PREPARATION state."""
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        return rollover

    def test_transition_when_time_reached(self, rollover_in_preparation):
        """Test that the task transitions the rollover when scheduled time is reached."""
        # Set transition time to the past
        rollover_in_preparation.transition_scheduled_at = timezone.now() - timedelta(hours=1)
        rollover_in_preparation.save()

        # Run the task
        check_rollover_transition(rollover_in_preparation.id)

        # Reload from database
        rollover_in_preparation.refresh_from_db()

        # Should be in TRANSITION state now
        assert rollover_in_preparation.state == CaRolloverState.TRANSITION
        check_rollover_transition(rollover_in_preparation.id)
        assert (
            AuditLog.objects.filter(
                operation_type=AuditLog.OperationType.CA_ROLLOVER_TRANSITIONED,
                target_object_id=str(rollover_in_preparation.pk),
            ).count()
            == 1
        )

    def test_expired_replacement_stays_in_preparation(self, rollover_in_preparation):
        """Refuse scheduled cutover when the replacement expired during preparation."""
        rollover = rollover_in_preparation
        rollover.transition_scheduled_at = timezone.now() - timedelta(minutes=1)
        rollover.save(update_fields=['transition_scheduled_at'])
        CertificateModel.objects.filter(pk=rollover.new_issuing_ca.credential.certificate_id).update(
            not_valid_after=timezone.now() - timedelta(seconds=1),
        )

        with pytest.raises(ValueError, match='currently valid'):
            check_rollover_transition(rollover.pk)

        rollover.refresh_from_db()
        assert rollover.state == CaRolloverState.PREPARATION

    def test_no_transition_when_time_not_reached(self, rollover_in_preparation):
        """Test that the task does not transition when scheduled time is in the future."""
        # Set transition time to the future
        rollover_in_preparation.transition_scheduled_at = timezone.now() + timedelta(hours=1)
        rollover_in_preparation.save()

        # Run the task
        check_rollover_transition(rollover_in_preparation.id)

        # Reload from database
        rollover_in_preparation.refresh_from_db()

        # Should still be in PREPARATION state
        assert rollover_in_preparation.state == CaRolloverState.PREPARATION

    def test_no_transition_when_no_time_set(self, rollover_in_preparation):
        """Test that the task does not transition when no scheduled time is set."""
        # Ensure no transition time is set
        rollover_in_preparation.transition_scheduled_at = None
        rollover_in_preparation.save()

        # Run the task
        check_rollover_transition(rollover_in_preparation.id)

        # Reload from database
        rollover_in_preparation.refresh_from_db()

        # Should still be in PREPARATION state
        assert rollover_in_preparation.state == CaRolloverState.PREPARATION

    def test_no_transition_when_not_in_preparation(self, issuing_ca_model, second_issuing_ca_model):
        """Test that the task does not transition when rollover is not in PREPARATION state."""
        # Create a rollover in PLANNED state
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
            transition_scheduled_at=timezone.now() - timedelta(hours=1),
        )

        # Run the task
        check_rollover_transition(rollover.id)

        # Reload from database
        rollover.refresh_from_db()

        # Should still be in PLANNED state
        assert rollover.state == CaRolloverState.PLANNED

    def test_raises_error_when_rollover_not_found(self):
        """Test that the task raises an error when rollover does not exist."""
        with pytest.raises(ValueError, match='CA Rollover with ID 99999 does not exist'):
            check_rollover_transition(99999)


class TestScheduleTransitionCheck:
    """Test the schedule_transition_check method on CaRolloverModel."""

    @pytest.fixture
    def rollover_in_preparation(self, issuing_ca_model, second_issuing_ca_model):
        """Create a rollover in PREPARATION state."""
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )
        rollover.start()
        return rollover

    def test_schedule_with_specific_time(self, rollover_in_preparation):
        """Replace only this rollover's legacy schedule."""
        transition_time = timezone.now() + timedelta(days=7)
        rollover_in_preparation.transition_scheduled_at = transition_time
        rollover_in_preparation.save()
        rollover_id = rollover_in_preparation.pk
        name = f'rollover_transition_check_{rollover_id}'
        task = 'pki.tasks.check_rollover_transition'
        legacy = Schedule.objects.create(name=f'{name}_1234', func=task)
        other = Schedule.objects.create(name=f'rollover_transition_check_{rollover_id}0_1234', func=task)

        rollover_in_preparation.schedule_transition_check()
        rollover_in_preparation.schedule_transition_check()

        assert not Schedule.objects.filter(pk=legacy.pk).exists()
        assert Schedule.objects.filter(pk=other.pk).exists()
        schedule = Schedule.objects.get(name=name)
        assert schedule.func == task
        assert schedule.schedule_type == Schedule.ONCE
        assert schedule.next_run == transition_time

    @patch('pki.models.ca_rollover.upsert_schedule')
    def test_schedule_without_specific_time(self, mock_schedule, rollover_in_preparation):
        """A manual transition removes any leftover schedule and queues no task."""
        name = f'rollover_transition_check_{rollover_in_preparation.pk}'
        Schedule.objects.create(name=name, func='pki.tasks.check_rollover_transition')

        rollover_in_preparation.schedule_transition_check()

        mock_schedule.assert_not_called()
        assert not Schedule.objects.filter(name=name).exists()

    @patch('pki.models.ca_rollover.upsert_schedule')
    @patch('pki.models.ca_rollover.Schedule')
    def test_no_schedule_when_not_in_preparation(
        self, mock_schedule_model, mock_schedule, issuing_ca_model, second_issuing_ca_model
    ):
        """Test that no scheduling happens when rollover is not in PREPARATION state."""
        rollover = CaRolloverModel.objects.create(
            old_issuing_ca=issuing_ca_model,
            new_issuing_ca=second_issuing_ca_model,
            state=CaRolloverState.PLANNED,
            strategy_type=CaRolloverStrategyType.IMPORT_CA,
        )

        # Call the scheduling method
        rollover.schedule_transition_check()

        # Verify schedule was NOT called
        mock_schedule.assert_not_called()
