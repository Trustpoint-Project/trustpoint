# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Database-backed worker loop for Workflow 2 jobs."""

from __future__ import annotations

import logging
import threading
import time
from contextlib import suppress
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING
from uuid import UUID

from django.db import connection, transaction
from django.db.models import Q
from django.utils import timezone

from workflows2.engine.executor import MAX_WEBHOOK_TIMEOUT_SECONDS
from workflows2.models import Workflow2Instance, Workflow2Job, Workflow2Run
from workflows2.services.transitions import WorkflowInstanceTransitionService, save_instance_status

if TYPE_CHECKING:
    from workflows2.services.runtime import WorkflowRuntimeService

# A lease shorter than the longest step recovers jobs that are still running.
DEFAULT_LEASE_SECONDS = MAX_WEBHOOK_TIMEOUT_SECONDS + 60

logger = logging.getLogger(__name__)

# Mechanical job rows are kept only long enough to debug recent runs.
JOB_RETENTION_DAYS = 30
JOB_PURGE_INTERVAL_SECONDS = 3600
APPROVAL_EXPIRY_INTERVAL_SECONDS = 30
_last_purge_at: float | None = None
_last_approval_expiry_at: float | None = None


@dataclass(frozen=True)
class WorkerStats:
    """Summarize one worker tick."""

    claimed: int
    processed: int
    created_next_jobs: int
    skipped: int
    recovered: int


class Workflow2DbWorker:
    """Consume queued jobs and advance workflow instances."""

    def __init__(
        self,
        *,
        runtime: WorkflowRuntimeService,
        worker_id: str,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        batch_limit: int = 1,
        heartbeat_enabled: bool = True,
    ) -> None:
        """Initialize the database-backed worker."""
        if lease_seconds <= 0:
            msg = 'lease_seconds must be positive'
            raise ValueError(msg)
        if batch_limit <= 0:
            msg = 'batch_limit must be positive'
            raise ValueError(msg)

        self.runtime = runtime
        self.worker_id = worker_id
        self.lease_seconds = lease_seconds
        self.batch_limit = batch_limit

        # Heartbeat is useful for long-running external worker steps.
        # On SQLite (dev), it causes extra concurrent writes and frequently triggers
        # "database is locked". For inline drain we also disable it explicitly.
        self.heartbeat_enabled = bool(heartbeat_enabled) and (connection.vendor != 'sqlite')

    def _start_heartbeat_thread(self, job_id: str, stop: threading.Event) -> threading.Thread | None:
        if not self.heartbeat_enabled:
            return None

        # renew at half the lease; never less than 1s
        interval = max(1.0, self.lease_seconds / 2)

        def _loop() -> None:
            while not stop.is_set():
                with suppress(Exception):
                    self.heartbeat(job_id)
                stop.wait(interval)

        t = threading.Thread(target=_loop, daemon=True)
        t.start()
        return t

    def tick(
        self,
        *,
        run_id: str | None = None,
        instance_id: UUID | str | None = None,
        deadline: float | None = None,
    ) -> WorkerStats:
        """Process up to one batch of queued jobs, optionally scoped to one run or instance."""
        recovered = self._recover_stale_running_jobs()
        self._purge_old_jobs()
        self._expire_due_approvals()

        claimed = 0
        processed = 0
        created_next = 0
        skipped = 0

        for _ in range(self.batch_limit):
            if deadline is not None and time.monotonic() >= deadline:
                break
            job = self._claim_one(run_id=run_id, instance_id=instance_id)
            if job is None:
                break
            claimed += 1

            _ok, made_next, did_skip = self._process_job(job)
            processed += 1
            created_next += 1 if made_next else 0
            skipped += 1 if did_skip else 0

        return WorkerStats(
            claimed=claimed,
            processed=processed,
            created_next_jobs=created_next,
            skipped=skipped,
            recovered=recovered,
        )

    def _expire_due_approvals(self) -> None:
        """Expire due approvals at most once per interval for this process."""
        global _last_approval_expiry_at  # noqa: PLW0603 - one throttle per process, not per worker instance
        now = time.monotonic()
        if _last_approval_expiry_at is not None and now - _last_approval_expiry_at < APPROVAL_EXPIRY_INTERVAL_SECONDS:
            return
        _last_approval_expiry_at = now
        from workflows2.services.runtime import expire_pending_approvals  # noqa: PLC0415

        try:
            expire_pending_approvals()
        except Exception:
            logger.exception('Failed to expire due Workflow 2 approvals.')

    def _purge_old_jobs(self) -> None:
        """Delete finished job rows past the retention window, at most once per interval."""
        global _last_purge_at  # noqa: PLW0603 - one throttle per process, not per worker instance
        now = time.monotonic()
        if _last_purge_at is not None and now - _last_purge_at < JOB_PURGE_INTERVAL_SECONDS:
            return
        _last_purge_at = now
        cutoff = timezone.now() - timedelta(days=JOB_RETENTION_DAYS)
        try:
            Workflow2Job.objects.filter(
                status__in=[
                    Workflow2Job.STATUS_DONE,
                    Workflow2Job.STATUS_CANCELLED,
                    Workflow2Job.STATUS_FAILED,
                ],
                updated_at__lt=cutoff,
            ).delete()
        except Exception:
            logger.exception('Failed to purge old Workflow 2 jobs.')

    @transaction.atomic
    def heartbeat(self, job_id: str) -> bool:
        """Renew the lease for a running job owned by this worker."""
        now = timezone.now()
        lease_until = now + timedelta(seconds=self.lease_seconds)
        updated = Workflow2Job.objects.filter(
            id=job_id,
            status=Workflow2Job.STATUS_RUNNING,
            locked_by=self.worker_id,
        ).update(locked_until=lease_until, updated_at=now)
        return updated == 1

    def _recover_stale_running_jobs(self) -> int:
        now = timezone.now()

        stale_jobs = Workflow2Job.objects.filter(status=Workflow2Job.STATUS_RUNNING, locked_until__lte=now)
        candidates = list(stale_jobs.order_by('locked_until', 'created_at').values_list('pk', 'instance_id'))

        count = 0
        for job_id, instance_id in candidates:
            with transaction.atomic():
                inst = Workflow2Instance.objects.select_for_update().filter(pk=instance_id).first()
                job = stale_jobs.select_for_update().filter(pk=job_id).first()
                if inst is None or job is None:
                    continue
                err = 'Lease expired (worker likely crashed).'

                job.status = Workflow2Job.STATUS_FAILED
                job.last_error = err
                job.locked_until = None
                job.locked_by = ''
                job.save(update_fields=['status', 'last_error', 'locked_until', 'locked_by', 'updated_at'])

                if inst.status not in {
                    *WorkflowInstanceTransitionService.TERMINAL_STATUSES,
                    *WorkflowInstanceTransitionService.WAITING_STATUSES,
                }:
                    WorkflowInstanceTransitionService.mark_paused(inst, reason='lease_expired', message=err)
                    save_instance_status(inst)

                if inst.run_id:
                    run = Workflow2Run.objects.select_for_update().get(id=inst.run_id)
                    self.runtime.recompute_run_status(run)

                count += 1

        return count

    @transaction.atomic
    def retry_instance(self, *, instance: Workflow2Instance) -> Workflow2Job:
        """Queue a retry job for an errored or paused instance."""
        instance = Workflow2Instance.objects.select_for_update().get(id=instance.id)

        if not WorkflowInstanceTransitionService.is_resumable(instance.status):
            msg = 'Can only resume instances in ERROR/PAUSED state'
            raise ValueError(msg)

        Workflow2Job.fail_running_for_resume(instance)
        WorkflowInstanceTransitionService.mark_queued(instance)
        save_instance_status(instance)

        job, _created = Workflow2Job.get_or_create_active(
            instance=instance,
            kind=Workflow2Job.KIND_RUN,
            run_after=timezone.now(),
        )
        return job

    def resume_instance(self, *, instance: Workflow2Instance) -> Workflow2Job:
        """Resume an instance by delegating to the retry flow."""
        return self.retry_instance(instance=instance)

    @transaction.atomic
    def _claim_one(self, *, run_id: str | None = None, instance_id: UUID | str | None = None) -> Workflow2Job | None:
        now = timezone.now()
        lease_until = now + timedelta(seconds=self.lease_seconds)

        qs = Workflow2Job.objects.select_for_update(skip_locked=True)
        if connection.vendor == 'sqlite':
            qs = Workflow2Job.objects.select_for_update()

        qs = (
            qs.filter(status=Workflow2Job.STATUS_QUEUED, run_after__lte=now)
            .filter(Q(locked_until__isnull=True) | Q(locked_until__lte=now))
            .order_by('run_after', 'created_at')
        )
        if run_id:
            qs = qs.filter(instance__run_id=UUID(str(run_id)))
        if instance_id:
            qs = qs.filter(instance_id=UUID(str(instance_id)))

        job = qs.first()
        if job is None:
            return None

        job.status = Workflow2Job.STATUS_RUNNING
        job.locked_until = lease_until
        job.locked_by = self.worker_id
        job.save(update_fields=['status', 'locked_until', 'locked_by', 'updated_at'])
        return job

    def _process_job(self, job: Workflow2Job) -> tuple[bool, bool, bool]:
        created_next = False
        skipped = False

        stop_evt = threading.Event()
        hb_thread = self._start_heartbeat_thread(str(job.id), stop_evt)

        try:
            with transaction.atomic():
                inst = Workflow2Instance.objects.select_for_update().get(id=job.instance_id)

                if inst.status in (
                    WorkflowInstanceTransitionService.WAITING_STATUSES
                    | WorkflowInstanceTransitionService.TERMINAL_STATUSES
                ) or not self.runtime.owns_job(job):
                    skipped = True
                    self._mark_done(job)
                    return True, False, skipped

                if inst.status != Workflow2Instance.STATUS_RUNNING:
                    WorkflowInstanceTransitionService.mark_running(inst)
                    save_instance_status(inst)

                if inst.run_id:
                    Workflow2Run.objects.filter(id=inst.run_id).update(
                        status=Workflow2Run.STATUS_RUNNING,
                        updated_at=timezone.now(),
                    )

            # Important: execute step OUTSIDE the outer atomic to reduce SQLite lock duration.
            # run_one_step() has its own transaction handling and failure persistence.
            # shortcut: a crash after the side effect but before the step row is written
            # can still repeat the step; add a pre-write marker if that ever matters.
            step_res = self.runtime.run_one_step(inst, claim=job)

            with transaction.atomic():
                # lock instance before job to match cancel/failure/recovery lock order
                locked_inst = Workflow2Instance.objects.select_for_update().get(id=job.instance_id)
                if not self._mark_done(job):
                    return False, False, True

                if not step_res.terminal:
                    _next_job, created_next = Workflow2Job.get_or_create_active(
                        instance=locked_inst,
                        kind=Workflow2Job.KIND_RUN,
                        run_after=timezone.now(),
                    )
                elif locked_inst.run_id:
                    run = Workflow2Run.objects.select_for_update().get(id=locked_inst.run_id)
                    self.runtime.recompute_run_status(run)
        except Exception as e:  # noqa: BLE001
            self._handle_failure(job, e)
            return False, False, False
        else:
            return True, created_next, skipped
        finally:
            stop_evt.set()
            if hb_thread is not None:
                hb_thread.join(timeout=1.0)

    @transaction.atomic
    def _mark_done(self, job: Workflow2Job) -> bool:
        return bool(
            Workflow2Job.objects.filter(
                id=job.id,
                status=Workflow2Job.STATUS_RUNNING,
                locked_by=self.worker_id,
            ).update(
                status=Workflow2Job.STATUS_DONE,
                locked_until=None,
                locked_by='',
                last_error='',
                updated_at=timezone.now(),
            )
        )

    @transaction.atomic
    def _handle_failure(self, job: Workflow2Job, exc: Exception) -> None:
        inst = Workflow2Instance.objects.select_for_update().filter(pk=job.instance_id).first()
        current_job = (
            Workflow2Job.objects.select_for_update()
            .filter(pk=job.pk, status=Workflow2Job.STATUS_RUNNING, locked_by=self.worker_id)
            .first()
        )
        if inst is None or current_job is None:
            return
        job = current_job
        err = f'{type(exc).__name__}: {exc}'

        if job.attempts < job.max_attempts:
            job.schedule_retry(error=err)
            job.save(
                update_fields=[
                    'attempts',
                    'last_error',
                    'run_after',
                    'status',
                    'locked_until',
                    'locked_by',
                    'updated_at',
                ]
            )

            if inst.status not in {
                *WorkflowInstanceTransitionService.TERMINAL_STATUSES,
                *WorkflowInstanceTransitionService.WAITING_STATUSES,
            }:
                WorkflowInstanceTransitionService.mark_queued(inst)
                save_instance_status(inst)

            if inst.run_id:
                run = Workflow2Run.objects.select_for_update().get(id=inst.run_id)
                self.runtime.recompute_run_status(run)
            return

        # Attempts exhausted => pause for human retry (do NOT finalize)
        job.status = Workflow2Job.STATUS_FAILED
        job.last_error = err
        job.locked_until = None
        job.locked_by = ''
        job.save(update_fields=['status', 'last_error', 'locked_until', 'locked_by', 'updated_at'])

        if inst.status not in {
            *WorkflowInstanceTransitionService.TERMINAL_STATUSES,
            *WorkflowInstanceTransitionService.WAITING_STATUSES,
        }:
            WorkflowInstanceTransitionService.mark_error(inst, reason='runtime_error', message=err)
            save_instance_status(inst)

        if inst.run_id:
            run = Workflow2Run.objects.select_for_update().get(id=inst.run_id)
            self.runtime.recompute_run_status(run)
