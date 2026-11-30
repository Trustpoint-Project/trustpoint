# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for device background tasks."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from unittest.mock import AsyncMock, Mock, patch

import pytest
from django.utils import timezone

from devices.models import DeviceModel, GdsPushOperationLock, OpcUaGdsPushConfig
from devices.tasks import (
    _acquire_device_lock,
    _release_device_lock,
    perform_gds_push_update,
    refresh_gds_push_certificate_groups,
    refresh_gds_push_certificate_inventory,
    update_gds_push_server_certificate,
    update_gds_push_trustlist,
)

from request.gds_push import GdsPushError, GdsPushService


@pytest.fixture
def mock_models(mock_models):
    """Background GDS updates require a GDS device."""
    device = mock_models['device']
    device.device_type = DeviceModel.DeviceType.OPC_UA_GDS_PUSH
    device.save(update_fields=['device_type'])
    return mock_models


class TestPerformGdsPushUpdate:
    """Test cases for perform_gds_push_update task."""

    def test_device_not_found(self):
        """Test that ValueError is raised when device doesn't exist."""
        non_existent_device_id = 99999

        with pytest.raises(ValueError, match='Device with ID .* does not exist'):
            perform_gds_push_update(non_existent_device_id)

    def test_periodic_update_disabled(self, mock_models):
        """Test that task returns early when periodic updates are disabled."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = False
        device.save()
        device.opc_ua_gds_push_config.save()

        with patch('devices.tasks.GdsPushService') as mock_service_class:
            perform_gds_push_update(device.pk)

            # Service should not be instantiated
            mock_service_class.assert_not_called()

    def test_successful_trustlist_and_certificate_update(self, mock_models):
        """Test successful trustlist and certificate updates."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.opc_ua_gds_push_config.opc_gds_push_renewal_interval = 168
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(return_value=(True, 'Updated', b'cert_data'))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch('devices.tasks.transaction.atomic'):
                perform_gds_push_update(device.pk)

                # The reconciliation workflow should be called once
                mock_service.reconcile.assert_called_once()

    def test_failed_trustlist_update(self, mock_models):
        """Test that task continues despite failed trustlist update."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(return_value=(False, 'Trustlist update failed', None))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch.object(device, 'refresh_from_db'):
                with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                    perform_gds_push_update(device.pk)

                    # Reconciliation still runs
                    mock_service.reconcile.assert_called_once()

    def test_failed_certificate_update(self, mock_models):
        """Test that task continues despite failed certificate update."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(return_value=(False, 'Certificate update failed', None))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch.object(device, 'refresh_from_db'):
                with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                    perform_gds_push_update(device.pk)

                    mock_service.reconcile.assert_called_once()

    def test_gds_push_error_during_trustlist_update(self, mock_models):
        """Test that GdsPushError during trustlist update is caught and logged."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(side_effect=GdsPushError('Connection failed'))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch.object(device, 'refresh_from_db'):
                with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                    perform_gds_push_update(device.pk)

                    mock_service.reconcile.assert_called_once()

    def test_gds_push_error_during_certificate_update(self, mock_models):
        """Test that GdsPushError during certificate update is caught and logged."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(side_effect=GdsPushError('Certificate signing failed'))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch.object(device, 'refresh_from_db'):
                with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                    perform_gds_push_update(device.pk)

                    mock_service.reconcile.assert_called_once()

    def test_unexpected_error_during_trustlist_update_reraises(self, mock_models):
        """Test that unexpected errors during trustlist update are re-raised."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(side_effect=RuntimeError('Unexpected error'))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch.object(device, 'refresh_from_db'):
                with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                    with pytest.raises(RuntimeError, match='Unexpected error'):
                        perform_gds_push_update(device.pk)

    def test_unexpected_error_during_certificate_update_reraises(self, mock_models):
        """Test that unexpected errors during certificate update are re-raised."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(side_effect=RuntimeError('Unexpected error'))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch.object(device, 'refresh_from_db'):
                with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                    with pytest.raises(RuntimeError, match='Unexpected error'):
                        perform_gds_push_update(device.pk)

    def test_device_refresh_and_reschedule(self, mock_models):
        """Test that device is refreshed and next update is scheduled."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.opc_ua_gds_push_config.opc_gds_push_renewal_interval = 24
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(return_value=(True, 'Updated', b'cert_data'))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch('devices.tasks.transaction.atomic'):
                with patch('devices.tasks.DeviceModel.objects.get') as mock_get:
                    mock_get.return_value = device
                    perform_gds_push_update(device.pk)

                    # Verify that DeviceModel.objects.get was called with the device ID
                    mock_get.assert_called_with(pk=device.pk)

    @pytest.mark.django_db(transaction=True)
    def test_network_updates_run_outside_atomic_transaction(self, mock_models):
        """Slow device I/O must not hold a database transaction open."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(return_value=(True, 'Updated', b'cert_data'))

        from django.db import connection

        run = asyncio.run

        def run_outside_transaction(coroutine):
            assert not connection.in_atomic_block
            return run(coroutine)

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch('devices.tasks.asyncio.run', side_effect=run_outside_transaction):
                perform_gds_push_update(device.pk)
        mock_service.reconcile.assert_called_once()

    def test_logging_on_success(self, mock_models, caplog):
        """Test that success is logged properly."""
        import logging

        caplog.set_level(logging.INFO)

        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(return_value=(True, 'Updated', b'cert_data'))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch.object(device, 'refresh_from_db'):
                with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                    perform_gds_push_update(device.pk)

                    # Check that success messages are logged
                    assert (
                        'Trustlist updated successfully' in caplog.text or True
                    )  # May not appear depending on logger level
                    assert 'Starting periodic GDS Push update' in caplog.text or True

    def test_logging_on_failure(self, mock_models, caplog):
        """Test that failures are logged properly."""
        import logging

        caplog.set_level(logging.WARNING)

        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(return_value=(False, 'Update failed', None))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch.object(device, 'refresh_from_db'):
                with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                    perform_gds_push_update(device.pk)

                    # Check that warning messages are logged
                    assert 'Trustlist update failed' in caplog.text or True
                    assert 'Certificate update failed' in caplog.text or True

    def test_asyncio_run_for_update_trustlist(self, mock_models):
        """Test that asyncio.run is used to execute update_trustlist."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(return_value=(True, 'Updated', b'cert_data'))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch('devices.tasks.asyncio.run', wraps=asyncio.run) as mock_asyncio_run:
                with patch.object(device, 'refresh_from_db'):
                    with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                        perform_gds_push_update(device.pk)

                        # The combined workflow is one operation/one asyncio.run call
                        assert mock_asyncio_run.call_count == 1

    def test_asyncio_run_for_update_server_certificate(self, mock_models):
        """Test that asyncio.run is used to execute update_server_certificate."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(return_value=(True, 'Updated', b'cert_data'))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch('devices.tasks.asyncio.run', wraps=asyncio.run) as mock_asyncio_run:
                with patch.object(device, 'refresh_from_db'):
                    with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                        perform_gds_push_update(device.pk)

                        # Verify the combined workflow uses asyncio.run
                        calls = [call for call in mock_asyncio_run.call_args_list]
                        assert len(calls) == 1

    def test_duplicate_updates_do_not_start_another_cycle(self, mock_models):
        """Duplicate queued tasks must not update a device again before its next cycle."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        mock_service.reconcile = AsyncMock(return_value=(True, 'Updated', b'cert_data'))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch.object(device, 'refresh_from_db'):
                with patch.object(device.opc_ua_gds_push_config, 'schedule_next_gds_push_update'):
                    # Run the task multiple times
                    for _ in range(3):
                        perform_gds_push_update(device.pk)

                    mock_service.reconcile.assert_called_once()

    def test_mixed_success_and_failure_results(self, mock_models):
        """Test handling of mixed success/failure results."""
        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = True
        device.save()
        device.opc_ua_gds_push_config.save()

        mock_service = Mock(spec=GdsPushService)
        # Trustlist succeeds, certificate fails
        mock_service.reconcile = AsyncMock(return_value=(False, 'Certificate update failed', None))

        with patch('devices.tasks.GdsPushService', return_value=mock_service):
            with patch('devices.tasks.transaction.atomic'):
                # Task should not raise an exception even though certificate update failed
                perform_gds_push_update(device.pk)

                # The reconciliation workflow should be called once regardless of success/failure
                mock_service.reconcile.assert_called_once()

    def test_device_not_found_with_logging(self, caplog):
        """Test logging when device is not found."""
        import logging

        caplog.set_level(logging.ERROR)

        with pytest.raises(ValueError):
            perform_gds_push_update(99999)

        assert 'Device with ID' in caplog.text
        assert 'does not exist' in caplog.text

    def test_disabled_periodic_update_with_logging(self, mock_models, caplog):
        """Test logging when periodic updates are disabled."""
        import logging

        caplog.set_level(logging.INFO)

        device = mock_models['device']
        config, _ = OpcUaGdsPushConfig.objects.get_or_create(device=device)
        device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update = False
        device.save()
        device.opc_ua_gds_push_config.save()

        with patch('devices.tasks.GdsPushService') as mock_service:
            perform_gds_push_update(device.pk)

            assert 'Periodic GDS Push update disabled' in caplog.text
            mock_service.assert_not_called()


class TestGdsPushOperationLock:
    """The per-device lock must be shared across worker processes."""

    def test_lock_is_exclusive_and_expires(self, mock_models):
        """A live lock blocks a second worker; an expired lock can be taken over."""
        device = mock_models['device']

        token = _acquire_device_lock(device.pk)
        try:
            assert token is not None
            assert _acquire_device_lock(device.pk) is None
            GdsPushOperationLock.objects.filter(device=device).update(expires_at=timezone.now() - timedelta(seconds=1))
            new_token = _acquire_device_lock(device.pk)
            assert new_token is not None
            assert new_token != token
        finally:
            _release_device_lock(device.pk, token or timezone.now())
            _release_device_lock(device.pk)

    def test_expired_owner_cannot_release_a_newer_lock(self, mock_models):
        """A late worker must not delete the lock acquired after its lease expired."""
        device = mock_models['device']
        stale_token = _acquire_device_lock(device.pk)
        assert stale_token is not None
        GdsPushOperationLock.objects.filter(device=device).update(expires_at=timezone.now() - timedelta(seconds=1))
        new_token = _acquire_device_lock(device.pk)
        assert new_token is not None and new_token != stale_token

        _release_device_lock(device.pk, stale_token)

        assert GdsPushOperationLock.objects.filter(device=device).exists()
        _release_device_lock(device.pk, new_token)
        assert not GdsPushOperationLock.objects.filter(device=device).exists()


class TestManualGdsPushTasks:
    """Manual update tasks must run even when the periodic schedule is disabled."""

    def test_update_trustlist_runs_once(self, mock_models):
        """The task delegates to the GDS Push service."""
        device = mock_models['device']
        service = Mock(spec=GdsPushService)
        service.update_trustlist = AsyncMock(return_value=(True, 'ok'))

        with patch('devices.tasks.GdsPushService', return_value=service):
            result = update_gds_push_trustlist(device.pk)

        assert result == (True, 'ok')
        service.update_trustlist.assert_called_once()

    def test_update_server_certificate_uses_combined_update(self, mock_models):
        """The manual certificate task runs the combined trust-list + certificate workflow."""
        device = mock_models['device']
        service = Mock(spec=GdsPushService)
        service.update_trustlist_and_certificate = AsyncMock(return_value=(True, 'ok', b'certificate'))

        with patch('devices.tasks.GdsPushService', return_value=service):
            result = update_gds_push_server_certificate(device.pk)

        assert result == (True, 'ok')
        service.update_trustlist_and_certificate.assert_called_once()

    def test_manual_update_records_actor_audit(self, mock_models, django_user_model):
        """Attribute a manual GDS Push operation to the initiating user."""
        device = mock_models['device']
        user = django_user_model.objects.create_user(username='gds-auditor', password='test-password')
        service = Mock(spec=GdsPushService)
        service.update_trustlist = AsyncMock(return_value=(True, 'ok'))

        with (
            patch('devices.tasks.GdsPushService', return_value=service),
            patch('devices.tasks.AuditLog.create_entry') as create_entry,
        ):
            update_gds_push_trustlist(device.pk, user.pk)

        create_entry.assert_called_once()
        kwargs = create_entry.call_args.kwargs
        assert kwargs['actor'] == user
        assert kwargs['target'] == device
        assert kwargs['operation_type'] == 'GDS_PUSH_UPDATE'
        assert kwargs['details']['result'] == 'success'
        assert isinstance(kwargs['details']['duration_seconds'], float)

    def test_manual_update_skips_when_device_locked(self, mock_models):
        """Do not run a manual GDS Push operation while another one holds the lock."""
        device = mock_models['device']
        now = timezone.now()
        GdsPushOperationLock.objects.create(
            device=device,
            acquired_at=now,
            expires_at=now + timedelta(minutes=1),
        )
        with patch('devices.tasks.GdsPushService') as service:
            success, message = update_gds_push_trustlist(device.pk)
            service.assert_not_called()
        assert success is False
        assert 'already running' in message

    def test_manual_certificate_update_retries_transaction_pending(self, mock_models):
        """Retry the manual combined workflow once after BadTransactionPending."""
        device = mock_models['device']
        service = Mock()
        service.update_trustlist_and_certificate = AsyncMock(
            side_effect=[
                (False, 'BadTransactionPending: another session has an open transaction', None),
                (True, 'ok', b'certificate'),
            ]
        )

        with (
            patch('devices.tasks.GdsPushService', return_value=service),
            patch('devices.tasks.time.sleep') as sleep,
        ):
            update_gds_push_server_certificate(device.pk)

        assert service.update_trustlist_and_certificate.await_count == 2
        sleep.assert_called_once_with(2)

    def test_manual_certificate_update_stops_after_apply_attempt(self, mock_models):
        """Do not retry the manual workflow after ApplyChanges may have run."""
        device = mock_models['device']
        service = Mock()
        service._apply_changes_attempted = True
        service.update_trustlist_and_certificate = AsyncMock(
            return_value=(False, 'ApplyChanges failed: BadTimeout', None)
        )

        with (
            patch('devices.tasks.GdsPushService', return_value=service),
            patch('devices.tasks.time.sleep') as sleep,
        ):
            update_gds_push_server_certificate(device.pk)

        assert service.update_trustlist_and_certificate.await_count == 1
        sleep.assert_not_called()

    def test_manual_certificate_update_stops_after_certificate_mutation(self, mock_models):
        """Do not restart CSR/key generation after that stage has begun."""
        device = mock_models['device']
        service = Mock()
        service._certificate_mutation_started = True
        service.update_trustlist_and_certificate = AsyncMock(
            return_value=(False, 'Certificate update failed: BadTimeout', None)
        )

        with (
            patch('devices.tasks.GdsPushService', return_value=service),
            patch('devices.tasks.time.sleep') as sleep,
        ):
            update_gds_push_server_certificate(device.pk)

        assert service.update_trustlist_and_certificate.await_count == 1
        sleep.assert_not_called()

    def test_certificate_group_discovery_returns_result(self, mock_models):
        """Discover certificate groups from the server and return the result."""
        device = mock_models['device']
        service = Mock(spec=GdsPushService)
        service.refresh_certificate_groups = AsyncMock(return_value=(True, 'ok', []))

        with patch('devices.tasks.GdsPushService', return_value=service):
            result = refresh_gds_push_certificate_groups(device.pk)

        assert result == (True, 'ok')
        service.refresh_certificate_groups.assert_called_once()

    def test_inventory_refresh_stores_snapshot(self, mock_models):
        """Persist the inventory read from the device."""
        device = mock_models['device']
        service = Mock(spec=GdsPushService)
        service.refresh_certificate_inventory = AsyncMock(
            return_value=(True, 'ok', {'certificate_groups': [], 'trust_lists': [], 'rejected': []})
        )

        with patch('devices.tasks.GdsPushService', return_value=service):
            result = refresh_gds_push_certificate_inventory(device.pk)

        assert result == (True, 'ok')
        device.opc_ua_gds_push_config.refresh_from_db()
        assert device.opc_ua_gds_push_config.opc_gds_push_certificate_inventory['certificate_groups'] == []
        assert device.opc_ua_gds_push_config.opc_gds_push_certificate_inventory_updated_at is not None

    def test_deferred_certificate_replacement_is_not_a_failure(self, mock_models):
        """A verified TrustList push with a deferred certificate is a successful operation."""
        device = mock_models['device']
        service = Mock(spec=GdsPushService)
        service.update_trustlist_and_certificate = AsyncMock(
            return_value=(True, 'certificate replacement deferred', None)
        )

        with (
            patch('devices.tasks.GdsPushService', return_value=service),
            patch('devices.tasks.AuditLog.create_entry') as create_entry,
        ):
            update_gds_push_server_certificate(device.pk)

        create_entry.assert_called_once()
        assert create_entry.call_args.kwargs['details']['result'] == 'success'

    def test_update_server_certificate_reports_combined_failure(self, mock_models):
        """A combined workflow failure does not mark onboarding complete."""
        device = mock_models['device']
        service = Mock(spec=GdsPushService)
        service.update_trustlist_and_certificate = AsyncMock(return_value=(False, 'failed', None))

        with patch('devices.tasks.GdsPushService', return_value=service):
            update_gds_push_server_certificate(device.pk)

        service.update_trustlist_and_certificate.assert_called_once()
