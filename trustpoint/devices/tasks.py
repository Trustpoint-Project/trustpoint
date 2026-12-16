# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Asynchronous tasks for device operations."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from asgiref.sync import async_to_sync
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone

from devices.domain_credential_renewal import renew_gds_push_domain_credential
from devices.models import DeviceModel, GdsPushOperationLock, OpcUaGdsPushConfig
from management.models.audit_log import AuditLog
from management.models.notifications import NotificationModel
from management.notifications import notify_operational_issue, resolve_operational_issue
from onboarding.enums import OnboardingStatus
from request.gds_push import GdsPushError, GdsPushService

if TYPE_CHECKING:
    from pki.models import IssuedCredentialModel

logger = logging.getLogger(__name__)

# The lease must outlive the task that holds it; Run Now shares this bound.
GDS_PUSH_LOCK_TIMEOUT_SECONDS = (settings.GDS_PUSH_TASK_TIMEOUT_SECONDS or 3600) + 60


def _acquire_device_lock(device_id: int) -> datetime | None:
    """Reserve the per-device GDS Push operation lock and return its owner token."""
    now = timezone.now()
    expires_at = now + timedelta(seconds=GDS_PUSH_LOCK_TIMEOUT_SECONDS)
    with transaction.atomic():
        lock, created = GdsPushOperationLock.objects.select_for_update().get_or_create(
            device_id=device_id,
            defaults={'acquired_at': now, 'expires_at': expires_at},
        )
        if created:
            return now
        if lock.expires_at > now:
            return None
        lock.acquired_at = now
        lock.expires_at = expires_at
        lock.save(update_fields=['acquired_at', 'expires_at'])
        return now


def _release_device_lock(device_id: int, owner_token: datetime | None = None) -> None:
    """Release a lock only when the caller still owns it."""
    locks = GdsPushOperationLock.objects.filter(device_id=device_id)
    if owner_token is not None:
        locks = locks.filter(acquired_at=owner_token)
    locks.delete()


def _record_gds_push_audit(
    device: DeviceModel,
    initiated_by_id: int | None,
    result: str,
    message: str,
    duration_seconds: float | None = None,
) -> None:
    """Record a GDS Push operation with optional user attribution and duration."""
    try:
        actor = get_user_model().objects.filter(pk=initiated_by_id).first() if initiated_by_id else None
        details: dict[str, object] = {'protocol': 'OPC UA GDS Push', 'result': result, 'message': message[:1000]}
        if duration_seconds is not None:
            details['duration_seconds'] = round(duration_seconds, 1)
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.GDS_PUSH_UPDATE,
            target=device,
            target_display=f'Device: {device.common_name}',
            actor=actor,
            details=details,
        )
    except Exception:
        logger.exception('Failed to record GDS Push audit entry for device %s', device.pk)


def _run_combined_update(service: GdsPushService, attempts: int = 2) -> tuple[bool, str, bytes | None]:
    """Run the combined workflow, retrying once when another transaction is pending."""
    success = False
    message = ''
    certificate: bytes | None = None
    for attempt in range(attempts):
        success, message, certificate = asyncio.run(service.update_trustlist_and_certificate())
        retryable = (
            'BadTransactionPending',
            'BadTimeout',
            'BadCommunicationError',
            'BadConnectionClosed',
            'BadServerNotConnected',
            'BadSecureChannelClosed',
        )
        if getattr(service, '_apply_changes_attempted', False) is True:
            logger.warning('ApplyChanges may already have been applied; not retrying the whole workflow')
            break
        if getattr(service, '_certificate_mutation_started', False) is True:
            logger.warning('Certificate key/issuance stage already started; not restarting it automatically')
            break
        if success or not any(name in message for name in retryable):
            break
        logger.warning('Transaction pending; retrying GDS Push update (%d/%d)', attempt + 1, attempts)
        time.sleep(2)
    return success, message, certificate


def _report_periodic_push_failure(device: DeviceModel, message: str) -> None:
    notify_operational_issue(
        f'GDS_PUSH_RECONCILIATION_FAILED_{device.pk}',
        NotificationModel.NotificationMessageType.GDS_PUSH_FAILED,
        NotificationModel.NotificationTypes.WARNING,
        {'device': device.common_name, 'error_message': message[:255]},
        device=device,
    )


@transaction.atomic
def _retry_busy_gds_push(device_id: int, *, renew_identity: bool) -> None:
    """Replace a consumed one-off schedule only if the saved cycle is still due."""
    config = OpcUaGdsPushConfig.objects.select_for_update().filter(device_id=device_id).first()
    if config is None:
        return
    delay = timedelta(minutes=1)
    if renew_identity:
        due = config.opc_gds_push_domain_credential_next_renewal_at
        if config.opc_gds_push_enable_domain_credential_renewal and (due is None or due <= timezone.now()):
            config.schedule_next_gds_push_domain_credential_renewal(retry_delay=delay)
    else:
        due = config.opc_gds_push_last_update_scheduled_at
        if config.opc_gds_push_enable_periodic_update and (due is None or due <= timezone.now()):
            config.schedule_next_gds_push_update(retry_delay=delay)


def perform_gds_push_update(device_id: int) -> None:  # noqa: C901, PLR0915
    """Perform a periodic GDS Push server certificate and trustlist update for a device.

    This function is executed by Django-Q2 as a background task.
    It reserves the next execution before updating the server certificate and trustlist,
    so concurrent queued tasks cannot start another renewal cycle.

    Args:
        device_id: Primary key of the DeviceModel to update.

    Raises:
        ValueError: If the device does not exist.
    """
    try:
        device = DeviceModel.objects.get(pk=device_id)
    except DeviceModel.DoesNotExist as exc:
        msg = f'Device with ID {device_id} does not exist'
        logger.exception('Device with ID %s does not exist', device_id)
        raise ValueError(msg) from exc

    logger.info('Starting periodic GDS Push update for device: %s', device.common_name)

    owner_token = _acquire_device_lock(device_id)
    if owner_token is None:
        logger.info('GDS Push operation already running for device %s; retrying when due', device.common_name)
        _retry_busy_gds_push(device_id, renew_identity=False)
        return

    try:
        with transaction.atomic():
            config = OpcUaGdsPushConfig.objects.select_for_update().filter(device=device).first()
            if (
                device.device_type != DeviceModel.DeviceType.OPC_UA_GDS_PUSH
                or config is None
                or not config.opc_gds_push_enable_periodic_update
            ):
                logger.info('Periodic GDS Push update disabled for device %s, skipping execution', device.common_name)
                return
            next_run = config.opc_gds_push_last_update_scheduled_at
            if next_run is not None and next_run > timezone.now():
                return
            # Reserve the next cycle before external I/O so stale or duplicate jobs cannot run it again.
            config.schedule_next_gds_push_update()

        try:
            service = GdsPushService(device=device)
            try:
                success, message, certificate_bytes = asyncio.run(service.reconcile())
                if device.gds_push_certificate_mappings.filter(enabled=True).exists():
                    mapped_success, mapped_message = asyncio.run(service.update_mapped_credentials())
                    if mapped_message and mapped_message != 'No enabled Application Credential mappings':
                        message = f'{message}; {mapped_message}'
                        success = success and mapped_success
                if success:
                    logger.info('GDS Push reconciliation succeeded for device %s: %s', device.common_name, message)
                    _record_gds_push_audit(device, None, 'success', message)
                    resolve_operational_issue(f'GDS_PUSH_RECONCILIATION_FAILED_{device.pk}')
                    if certificate_bytes and device.onboarding_config is not None:
                        device.onboarding_config.onboarding_status = OnboardingStatus.ONBOARDED
                        device.onboarding_config.save(update_fields=['onboarding_status'])
                else:
                    logger.warning('GDS Push reconciliation failed for device %s: %s', device.common_name, message)
                    _record_gds_push_audit(device, None, 'failed', message)
                    _report_periodic_push_failure(device, message)
            except GdsPushError as exc:
                logger.exception('GDS Push error during reconciliation for device %s', device.common_name)
                _record_gds_push_audit(device, None, 'failed', str(exc))
                _report_periodic_push_failure(device, str(exc))
        except Exception:
            logger.exception('Unexpected error during GDS Push update for device %s', device.common_name)
            _report_periodic_push_failure(device, 'Periodic reconciliation failed unexpectedly.')
            # Preserve queue retries without overwriting renewal settings saved during device I/O.
            OpcUaGdsPushConfig.objects.filter(
                pk=config.pk,
                opc_gds_push_last_update_scheduled_at=config.opc_gds_push_last_update_scheduled_at,
            ).update(opc_gds_push_last_update_scheduled_at=next_run)
            raise
    finally:
        _release_device_lock(device_id, owner_token)


def update_gds_push_trustlist(device_id: int, initiated_by_id: int | None = None) -> tuple[bool, str]:
    """Push the current trustlist to one OPC UA GDS Push device and return the result."""
    started = time.monotonic()
    device = DeviceModel.objects.filter(pk=device_id).first()
    if device is None:
        message = f'Device {device_id} was deleted; the trustlist update was not started.'
        logger.info(message)
        return False, message
    owner_token = _acquire_device_lock(device_id)
    if owner_token is None:
        message = 'Another GDS Push operation is already running; the trustlist update was not started.'
        logger.warning(
            'GDS Push operation already running for device %s; skipping trustlist update', device.common_name
        )
        _record_gds_push_audit(
            device,
            initiated_by_id,
            'skipped',
            message,
            duration_seconds=time.monotonic() - started,
        )
        return False, message
    try:
        try:
            success, message = asyncio.run(GdsPushService(device=device).update_trustlist())
        except Exception as e:
            logger.exception('Trustlist update failed for device %s', device.common_name)
            message = str(e)
            _record_gds_push_audit(
                device,
                initiated_by_id,
                'error',
                message,
                duration_seconds=time.monotonic() - started,
            )
            return False, message
        if success:
            logger.info('Trustlist updated for device %s: %s', device.common_name, message)
            _record_gds_push_audit(
                device,
                initiated_by_id,
                'success',
                message,
                duration_seconds=time.monotonic() - started,
            )
        else:
            logger.warning('Trustlist update rejected for device %s: %s', device.common_name, message)
            _record_gds_push_audit(
                device,
                initiated_by_id,
                'failed',
                message,
                duration_seconds=time.monotonic() - started,
            )
        return success, message
    finally:
        _release_device_lock(device_id, owner_token)


def update_gds_push_server_certificate(device_id: int, initiated_by_id: int | None = None) -> tuple[bool, str]:
    """Push a server certificate to one OPC UA GDS Push device and return the result."""
    started = time.monotonic()
    device = DeviceModel.objects.filter(pk=device_id).first()
    if device is None:
        message = f'Device {device_id} was deleted; the server certificate update was not started.'
        logger.info(message)
        return False, message
    owner_token = _acquire_device_lock(device_id)
    if owner_token is None:
        message = 'Another GDS Push operation is already running; the server certificate update was not started.'
        logger.warning(
            'GDS Push operation already running for device %s; skipping server certificate update', device.common_name
        )
        _record_gds_push_audit(
            device,
            initiated_by_id,
            'skipped',
            message,
            duration_seconds=time.monotonic() - started,
        )
        return False, message

    try:
        service = GdsPushService(device=device)
        try:
            success, message, certificate_bytes = _run_combined_update(service)
        except Exception as e:
            logger.exception('Combined GDS Push update failed for device %s', device.common_name)
            message = str(e)
            _record_gds_push_audit(
                device,
                initiated_by_id,
                'error',
                message,
                duration_seconds=time.monotonic() - started,
            )
            return False, message
        if not success:
            logger.warning('GDS Push update rejected for device %s: %s', device.common_name, message)
            _record_gds_push_audit(
                device,
                initiated_by_id,
                'failed',
                message,
                duration_seconds=time.monotonic() - started,
            )
            return False, message
        logger.info('GDS Push update succeeded for device %s: %s', device.common_name, message)
        _record_gds_push_audit(
            device,
            initiated_by_id,
            'success',
            message,
            duration_seconds=time.monotonic() - started,
        )
        if certificate_bytes and device.onboarding_config is not None:
            device.onboarding_config.onboarding_status = OnboardingStatus.ONBOARDED
            device.onboarding_config.save(update_fields=['onboarding_status'])
        return True, message
    finally:
        _release_device_lock(device_id, owner_token)


def update_gds_push_mapped_credentials(device_id: int, initiated_by_id: int | None = None) -> None:
    """Issue, renew and verify mapped Application Credentials for one GDS Push device."""
    device = DeviceModel.objects.filter(pk=device_id).first()
    if device is None:
        logger.info('Device %s was deleted; skipping mapped credential update', device_id)
        return
    owner_token = _acquire_device_lock(device_id)
    if owner_token is None:
        logger.warning(
            'GDS Push operation already running for device %s; skipping mapped credential update',
            device.common_name,
        )
        _record_gds_push_audit(
            device,
            initiated_by_id,
            'skipped',
            'Another GDS Push operation was already running; mapped credentials were not updated.',
        )
        return
    try:
        try:
            success, message = asyncio.run(GdsPushService(device=device).update_mapped_credentials())
        except Exception as e:
            logger.exception('Mapped credential update failed for device %s', device.common_name)
            _record_gds_push_audit(device, initiated_by_id, 'error', str(e))
            return
        if success:
            logger.info('Mapped credentials updated for device %s: %s', device.common_name, message)
            _record_gds_push_audit(device, initiated_by_id, 'success', message)
        else:
            logger.warning('Mapped credential update rejected for device %s: %s', device.common_name, message)
            _record_gds_push_audit(device, initiated_by_id, 'failed', message)
    finally:
        _release_device_lock(device_id, owner_token)


def refresh_gds_push_certificate_groups(device_id: int, initiated_by_id: int | None = None) -> tuple[bool, str]:
    """Discover certificate groups and persist them for mapping configuration."""
    started = time.monotonic()
    device = DeviceModel.objects.filter(pk=device_id).first()
    if device is None:
        message = f'Device {device_id} was deleted; certificate group discovery was not started.'
        logger.info(message)
        return False, message
    owner_token = _acquire_device_lock(device_id)
    if owner_token is None:
        message = 'Another GDS Push operation is already running; certificate group discovery was not started.'
        _record_gds_push_audit(
            device,
            initiated_by_id,
            'skipped',
            message,
            duration_seconds=time.monotonic() - started,
        )
        return False, message
    try:
        try:
            success, message, _groups = asyncio.run(GdsPushService(device=device).refresh_certificate_groups())
        except Exception as e:
            logger.exception('Certificate group discovery failed for device %s', device.common_name)
            message = str(e)
            _record_gds_push_audit(
                device,
                initiated_by_id,
                'error',
                message,
                duration_seconds=time.monotonic() - started,
            )
            return False, message
        _record_gds_push_audit(
            device,
            initiated_by_id,
            'success' if success else 'failed',
            message,
            duration_seconds=time.monotonic() - started,
        )
        return success, message
    finally:
        _release_device_lock(device_id, owner_token)


def refresh_gds_push_certificate_inventory(device_id: int, initiated_by_id: int | None = None) -> tuple[bool, str]:
    """Read the current certificate inventory from one OPC UA GDS Push device and return the result."""
    started = time.monotonic()
    device = DeviceModel.objects.filter(pk=device_id).first()
    if device is None:
        message = f'Device {device_id} was deleted; the certificate inventory read was not started.'
        logger.info(message)
        return False, message
    owner_token = _acquire_device_lock(device_id)
    if owner_token is None:
        message = 'Another GDS Push operation is already running; the certificate inventory read was not started.'
        logger.warning(
            'GDS Push operation already running for device %s; skipping certificate inventory', device.common_name
        )
        _record_gds_push_audit(
            device,
            initiated_by_id,
            'skipped',
            message,
            duration_seconds=time.monotonic() - started,
        )
        return False, message
    try:
        try:
            success, message, inventory = asyncio.run(GdsPushService(device=device).refresh_certificate_inventory())
        except Exception as e:
            logger.exception('Certificate inventory failed for device %s', device.common_name)
            message = str(e)
            _record_gds_push_audit(
                device,
                initiated_by_id,
                'error',
                message,
                duration_seconds=time.monotonic() - started,
            )
            return False, message
        if success:
            config = OpcUaGdsPushConfig.objects.filter(device=device).first()
            if config is not None:
                config.opc_gds_push_certificate_inventory = inventory
                config.opc_gds_push_certificate_inventory_updated_at = timezone.now()
                config.save(
                    update_fields=[
                        'opc_gds_push_certificate_inventory',
                        'opc_gds_push_certificate_inventory_updated_at',
                    ]
                )
            logger.info('Certificate inventory read for device %s: %s', device.common_name, message)
            _record_gds_push_audit(
                device,
                initiated_by_id,
                'success',
                message,
                duration_seconds=time.monotonic() - started,
            )
        else:
            logger.warning('Certificate inventory rejected for device %s: %s', device.common_name, message)
            _record_gds_push_audit(
                device,
                initiated_by_id,
                'failed',
                message,
                duration_seconds=time.monotonic() - started,
            )
        return success, message
    finally:
        _release_device_lock(device_id, owner_token)


def perform_gds_push_domain_credential_renewal(device_id: int) -> None:
    """Renew the local GDS identity and schedule its next independent renewal cycle."""
    initial_device = DeviceModel.objects.filter(pk=device_id).first()
    if initial_device is None:
        logger.info('Device %s was deleted; skipping domain credential renewal', device_id)
        return
    if (
        initial_device.device_type != DeviceModel.DeviceType.OPC_UA_GDS_PUSH
        or not hasattr(initial_device, 'opc_ua_gds_push_config')
        or not initial_device.opc_ua_gds_push_config.opc_gds_push_enable_domain_credential_renewal
    ):
        return

    owner_token = _acquire_device_lock(device_id)
    if owner_token is None:
        logger.info('GDS Push operation already running for device %s; retrying credential renewal', device_id)
        _retry_busy_gds_push(device_id, renew_identity=True)
        return

    try:
        with transaction.atomic():
            device = DeviceModel.objects.select_for_update().filter(pk=device_id).first()
            if device is None:
                logger.info('Device %s was deleted; skipping domain credential renewal', device_id)
                return
            if (
                device.device_type != DeviceModel.DeviceType.OPC_UA_GDS_PUSH
                or not hasattr(device, 'opc_ua_gds_push_config')
                or not device.opc_ua_gds_push_config.opc_gds_push_enable_domain_credential_renewal
            ):
                return
            config = device.opc_ua_gds_push_config
            next_run = config.opc_gds_push_domain_credential_next_renewal_at
            if next_run is not None and next_run > timezone.now():
                # A queued task may belong to settings that have since been replaced.
                return
            # Reserve this cycle before releasing the row lock so two workers cannot renew twice.
            config.schedule_next_gds_push_domain_credential_renewal()

        try:
            # shortcut: the replacement is verified over the network inside the atomic renewal;
            # move issuance/verification/revocation into separate transactions if lock time becomes an issue.
            def verify_replacement(replacement: IssuedCredentialModel) -> tuple[bool, str]:
                service = GdsPushService(device=device)
                service.domain_credential = replacement
                return async_to_sync(service.verify_connection)()

            with transaction.atomic():
                replacement = renew_gds_push_domain_credential(device, verify=verify_replacement)
            logger.info('Renewed GDS Push domain credential for device %s: %s', device_id, replacement.pk)
        except Exception as exc:
            logger.exception('Domain credential renewal failed for device %s; retaining previous identity', device_id)
            # An expired domain credential stops all management of the device, so surface every failure.
            notify_operational_issue(
                f'GDS_PUSH_DOMAIN_CREDENTIAL_RENEWAL_FAILED_{device_id}',
                NotificationModel.NotificationMessageType.GDS_PUSH_DOMAIN_CREDENTIAL_RENEWAL_FAILED,
                NotificationModel.NotificationTypes.WARNING,
                {'device': device.common_name, 'error_message': str(exc)[:500]},
                device=device,
            )
            config.schedule_next_gds_push_domain_credential_renewal(retry_delay=timedelta(hours=1))
        else:
            resolve_operational_issue(f'GDS_PUSH_DOMAIN_CREDENTIAL_RENEWAL_FAILED_{device_id}')
    finally:
        _release_device_lock(device_id, owner_token)
