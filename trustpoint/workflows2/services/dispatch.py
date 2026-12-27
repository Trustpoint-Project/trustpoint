# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Dispatch workflow runs from incoming events using inline or worker execution."""

from __future__ import annotations

import time
from contextlib import suppress
from dataclasses import asdict, dataclass
from datetime import timedelta
from functools import partial
from typing import Any, Literal

from django.db import IntegrityError, OperationalError, connection, transaction
from django.utils import timezone

from management.models.workflows2 import WorkflowExecutionConfig
from workflows2.engine.context import RuntimeContext
from workflows2.engine.eval import eval_condition
from workflows2.engine.executor import MAX_WEBHOOK_TIMEOUT_SECONDS, WorkflowExecutor
from workflows2.events.triggers import Triggers
from workflows2.models import (
    Workflow2Definition,
    Workflow2Instance,
    Workflow2Job,
    Workflow2Run,
    Workflow2WorkerHeartbeat,
)
from workflows2.services.runtime import WorkflowRuntimeService
from workflows2.services.transitions import WorkflowRunTransitionService
from workflows2.services.worker import Workflow2DbWorker

DispatchStatus = Literal['completed', 'blocked', 'running']

# Inline workers run inside a web request and do not renew a heartbeat, so the
# lease must cover the longest possible step (webhook timeout) plus a margin.
INLINE_WORKER_LEASE_SECONDS = MAX_WEBHOOK_TIMEOUT_SECONDS + 60
# Keep an inline drain well below gunicorn's 300 s timeout.
MAX_INLINE_DRAIN_SECONDS = 120


@dataclass(frozen=True)
class DispatchOutcome:
    """Describe the high-level outcome of dispatching one event."""

    status: DispatchStatus
    run: Workflow2Run
    instances: list[Workflow2Instance]


@dataclass(frozen=True)
class EventSource:
    """Describe the source scope attached to one emitted event."""

    trustpoint: bool = True
    ca_id: int | None = None
    domain_id: int | None = None
    device_id: int | None = None
    user_id: int | None = None
    role_id: int | None = None
    organization_id: int | None = None
    tls_id: int | None = None


class WorkflowDispatchService:
    """Provide event dispatch with one scheduling model.

    Single scheduling system:
      - ALWAYS create Workflow2Job rows.
      - Execution ALWAYS happens via worker semantics (one step per job).
      - "inline" means: enqueue jobs and drain them in-process until blocked/finished.
      - "worker" means: enqueue jobs and return (external worker continues).

    SQLite note:
      - If dispatch runs inside a transaction (common during model save),
        draining immediately can trigger 'database is locked'.
      - We therefore drain via transaction.on_commit when inside an atomic block.
    """

    def __init__(self, *, executor: WorkflowExecutor | None = None) -> None:
        """Initialize the dispatch service and its runtime dependency."""
        self.executor = executor or WorkflowExecutor()
        self.runtime = WorkflowRuntimeService(executor=self.executor)

    def _load_exec_cfg(self) -> WorkflowExecutionConfig:
        return WorkflowExecutionConfig.load()

    def _worker_available(self, *, stale_after_seconds: int) -> bool:
        cutoff = timezone.now() - timedelta(seconds=stale_after_seconds)
        return Workflow2WorkerHeartbeat.objects.filter(last_seen__gte=cutoff).exists()

    def _effective_mode(self) -> str:
        """Return the canonical execution mode: ``inline`` or ``worker``.

        WorkflowExecutionConfig.mode:
          - "inline" => drain in-process
          - "worker" => enqueue only
          - "auto"   => worker if a worker heartbeat is fresh, else inline
        """
        cfg = self._load_exec_cfg()
        mode = str(cfg.mode).lower()

        if mode == 'inline':
            return 'inline'
        if mode == 'worker':
            return 'worker'

        stale = int(getattr(cfg, 'worker_stale_after_seconds', 30) or 30)
        return 'worker' if self._worker_available(stale_after_seconds=stale) else 'inline'

    def runs_inline(self) -> bool:
        """Return whether dispatch currently drains jobs inline."""
        return self._effective_mode() == 'inline'

    def _has_pending_inline_backlog(self, *, min_age_seconds: int = 0) -> bool:
        """Return whether there are queued or stale jobs that inline execution can pick up."""
        now = timezone.now()
        if Workflow2Job.objects.filter(
            status=Workflow2Job.STATUS_QUEUED,
            run_after__lte=now,
            instance__created_at__lte=now - timedelta(seconds=min_age_seconds),
        ).exists():
            return True

        return Workflow2Job.objects.filter(
            status=Workflow2Job.STATUS_RUNNING,
            locked_until__isnull=False,
            locked_until__lte=now,
        ).exists()

    def _drain_jobs_in_process(
        self,
        *,
        worker_id: str = 'inline-worker',
        max_ticks: int = 200,
        max_jobs: int = 50,
        raise_on_limit: bool = True,
        run_id: str | None = None,
    ) -> None:
        """Drain runnable jobs until nothing is claimable (blocked or empty).

        For inline drain we disable heartbeat to avoid concurrent DB writes.
        Also includes a small SQLite lock backoff.
        """
        # Inline steps run inside a web request, so use an executor that caps their wait time.
        inline_executor = WorkflowExecutor(inline=True)
        worker = Workflow2DbWorker(
            runtime=WorkflowRuntimeService(executor=inline_executor),
            worker_id=worker_id,
            lease_seconds=INLINE_WORKER_LEASE_SECONDS,
            batch_limit=max_jobs,
            heartbeat_enabled=False,
        )

        deadline = time.monotonic() + MAX_INLINE_DRAIN_SECONDS
        for i in range(max_ticks):
            if time.monotonic() >= deadline:
                return
            try:
                stats = worker.tick(run_id=run_id, deadline=deadline)
            except OperationalError as e:
                msg = str(e).lower()
                if connection.vendor == 'sqlite' and 'database is locked' in msg:
                    # brief backoff; lock should clear after outer transaction commits
                    time.sleep(min(0.25, 0.01 * (i + 1)))
                    continue
                raise

            if stats.claimed == 0 and stats.recovered == 0:
                return

        if raise_on_limit:
            msg = 'Inline drain exceeded max_ticks (possible infinite job loop)'
            raise RuntimeError(msg)

    def _drain_after_commit(
        self,
        run_id: str | None = None,
        *,
        max_ticks: int = 200,
        max_jobs: int = 50,
        raise_on_limit: bool = True,
    ) -> None:
        """Drain queued jobs after commit and refresh the run status."""
        try:
            self._drain_jobs_in_process(
                worker_id='inline-worker',
                max_ticks=max_ticks,
                max_jobs=max_jobs,
                raise_on_limit=raise_on_limit,
                run_id=run_id,
            )
        finally:
            with suppress(Exception):
                if run_id:
                    run = Workflow2Run.objects.get(id=run_id)
                    self.runtime.recompute_run_status(run)

    def drain_pending_jobs_if_inline(  # noqa: PLR0913 - Scope, limits and manual override for the same dispatcher
        self,
        *,
        run_id: str | None = None,
        max_ticks: int = 200,
        max_jobs: int = 50,
        raise_on_limit: bool = True,
        min_age_seconds: int = 0,
        force: bool = False,
    ) -> bool:
        """Drain pending worker jobs when the current execution mode routes work inline."""
        if not force and not self.runs_inline():
            return False
        if not self._has_pending_inline_backlog(min_age_seconds=min_age_seconds):
            return False

        if connection.in_atomic_block:
            transaction.on_commit(
                partial(
                    self._drain_after_commit,
                    run_id,
                    max_ticks=max_ticks,
                    max_jobs=max_jobs,
                    raise_on_limit=raise_on_limit,
                )
            )
        else:
            self._drain_after_commit(run_id, max_ticks=max_ticks, max_jobs=max_jobs, raise_on_limit=raise_on_limit)

        return True

    def emit_event(
        self,
        *,
        on: str,
        event: dict[str, Any],
        source: EventSource,
        initial_vars: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> list[Workflow2Instance]:
        """Dispatch an event and return any created workflow instances."""
        _, instances = self._emit_event_internal(
            on=on,
            event=event,
            source=source,
            initial_vars=initial_vars,
            idempotency_key=idempotency_key,
        )
        return instances

    @transaction.atomic
    def _emit_event_internal(
        self,
        *,
        on: str,
        event: dict[str, Any],
        source: EventSource,
        initial_vars: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[Workflow2Run | None, list[Workflow2Instance]]:
        """Dispatch an event and return the exact run plus any created workflow instances."""
        normalized_idempotency_key = idempotency_key or ''
        if not Workflow2Definition.objects.filter(enabled=True, trigger_on=on).exists():
            return None, []
        run = self.get_or_create_run(
            on=on,
            event=event,
            source=source,
            idempotency_key=normalized_idempotency_key,
        )

        existing = list(Workflow2Instance.objects.filter(run=run).order_by('created_at'))
        if existing:
            self.runtime.recompute_run_status(run)
            # A retried request is the only event in an inline deployment, so it
            # must pick up jobs a previous drain left behind at its time cap.
            if self.runs_inline():
                self.drain_pending_jobs_if_inline(run_id=str(run.id))
            return run, existing

        defs = self._select_definitions(
            on=on,
            event=event,
            source=source,
            initial_vars=initial_vars,
        )
        if not defs:
            run.delete()
            return None, []

        mode = self._effective_mode()

        out: list[Workflow2Instance] = []
        for d in defs:
            inst = self._create_instance(run=run, definition=d, event=event, initial_vars=initial_vars)
            self._enqueue_job(instance=inst, kind=Workflow2Job.KIND_RUN)
            out.append(inst)

        if mode == 'inline':
            self.drain_pending_jobs_if_inline(run_id=str(run.id))
        else:
            self.runtime.recompute_run_status(run)

        return run, out

    def emit_event_outcome(
        self,
        *,
        on: str,
        event: dict[str, Any],
        source: EventSource,
        initial_vars: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> DispatchOutcome | None:
        """Dispatch an event and return a high-level status summary.

        Returns ``None`` when no enabled Workflow 2 definition matches the emitted event.
        """
        run, instances = self._emit_event_internal(
            on=on,
            event=event,
            source=source,
            initial_vars=initial_vars,
            idempotency_key=idempotency_key or '',
        )

        if len(instances) == 0:
            return None

        if run is None:
            msg = 'Dispatch created instances without an associated run'
            raise RuntimeError(msg)
        run.refresh_from_db(fields=['status', 'finalized', 'updated_at'])

        if run.status in WorkflowRunTransitionService.BLOCKED_STATUSES:
            return DispatchOutcome(status='blocked', run=run, instances=instances)

        if run.status in WorkflowRunTransitionService.TERMINAL_STATUSES:
            return DispatchOutcome(status='completed', run=run, instances=instances)

        return DispatchOutcome(status='running', run=run, instances=instances)

    def continue_instance(self, *, instance: Workflow2Instance, drain: bool = True) -> Workflow2Job:
        """Queue the next job and, unless a caller defers it, apply the normal dispatch policy."""
        job, _created = Workflow2Job.get_or_create_active(
            instance=instance,
            kind=Workflow2Job.KIND_RUN,
            run_after=timezone.now(),
        )

        run_id = getattr(instance, 'run_id', None)
        if run_id:
            run = Workflow2Run.objects.get(id=run_id)
            self.runtime.recompute_run_status(run)

        if drain:
            self.drain_pending_jobs_if_inline(run_id=str(run_id) if run_id else None)

        return job

    @transaction.atomic
    def get_or_create_run(
        self,
        *,
        on: str,
        event: dict[str, Any],
        source: EventSource,
        idempotency_key: str | None = None,
    ) -> Workflow2Run:
        """Return an existing idempotent run or create a new one."""
        normalized_idempotency_key = idempotency_key or ''
        if normalized_idempotency_key:
            existing = self._get_idempotent_run(on=on, idempotency_key=normalized_idempotency_key)
            if existing is not None:
                return existing

        try:
            with transaction.atomic():
                return Workflow2Run.objects.create(
                    trigger_on=on,
                    event_json=event,
                    source_json=asdict(source),
                    idempotency_key=normalized_idempotency_key,
                    status=Workflow2Run.STATUS_QUEUED,
                    finalized=False,
                )
        except IntegrityError:
            if not normalized_idempotency_key:
                raise

        existing = self._get_idempotent_run(on=on, idempotency_key=normalized_idempotency_key)
        if existing is None:
            msg = 'Run creation raced but no existing idempotent run was found'
            raise RuntimeError(msg)
        return existing

    @staticmethod
    def _get_idempotent_run(
        *,
        on: str,
        idempotency_key: str,
    ) -> Workflow2Run | None:
        """Return the newest run currently claiming the given idempotency key."""
        if not idempotency_key:
            return None
        return (
            Workflow2Run.objects.select_for_update()
            .filter(trigger_on=on, idempotency_key=idempotency_key)
            .order_by('-created_at')
            .first()
        )

    @staticmethod
    @transaction.atomic
    def release_run_idempotency(
        *,
        run_id: Any,
        actor: Any | None = None,
        reason: str = '',
        mode: str = 'automatic',
    ) -> bool:
        """Release the idempotency key so the same request can create a new run."""
        run = Workflow2Run.objects.select_for_update().filter(id=run_id).first()
        if run is None or not run.idempotency_key:
            return False
        if run.status not in {
            *WorkflowRunTransitionService.TERMINAL_STATUSES,
        }:
            return False

        released_key = run.idempotency_key
        run.idempotency_key = ''
        run.idempotency_released_key = released_key
        run.idempotency_released_at = timezone.now()
        run.idempotency_released_by = WorkflowDispatchService._release_actor_label(actor)
        run.idempotency_release_reason = reason or 'Idempotency key released.'
        run.idempotency_release_mode = mode[:16]
        run.save(
            update_fields=[
                'idempotency_key',
                'idempotency_released_key',
                'idempotency_released_at',
                'idempotency_released_by',
                'idempotency_release_reason',
                'idempotency_release_mode',
                'updated_at',
            ]
        )
        return True

    @staticmethod
    def _release_actor_label(actor: Any | None) -> str:
        if actor is None:
            return ''
        get_username = getattr(actor, 'get_username', None)
        if callable(get_username):
            return str(get_username() or '')[:150]
        return str(actor)[:150]

    def _select_definitions(
        self,
        *,
        on: str,
        event: dict[str, Any],
        source: EventSource,
        initial_vars: dict[str, Any] | None,
    ) -> list[Workflow2Definition]:
        """Return enabled definitions matching the trigger and source scope."""
        qs = (
            Workflow2Definition.objects.select_for_update()
            .filter(enabled=True, trigger_on=on)
            .order_by('created_at', 'id')
        )
        defs = list(qs)

        matched: list[Workflow2Definition] = []
        ctx = RuntimeContext(event=event, vars=dict(initial_vars or {}))
        for d in defs:
            ir = d.ir_json if isinstance(d.ir_json, dict) else {}
            if not bool(ir.get('enabled', True)):
                continue

            trig = ir.get('trigger', {}) if isinstance(ir, dict) else {}
            if on in Triggers.ENROLLMENT and trig.get('phase', 'before_issuance') != event.get(
                'phase',
                'before_issuance',
            ):
                continue
            sources = trig.get('sources', {}) if isinstance(trig, dict) else {}
            if not self._matches_sources(sources, source):
                continue

            apply_items = ir.get('apply', [])
            if not self._matches_apply(apply_items, ctx):
                continue

            matched.append(d)
        return matched

    @staticmethod
    def _matches_apply(apply_items: Any, ctx: RuntimeContext) -> bool:
        if apply_items is None:
            return True
        if not isinstance(apply_items, list):
            return False
        return all(eval_condition(item, ctx) for item in apply_items)

    @staticmethod
    def _matches_sources(ir_sources: dict[str, Any], source: EventSource) -> bool:
        """Return whether one definition source filter matches the event source."""
        trustpoint_wide = bool(ir_sources.get('trustpoint', False))
        if trustpoint_wide:
            return True

        ca_ids = ir_sources.get('ca_ids') or []
        domain_ids = ir_sources.get('domain_ids') or []
        device_ids = {str(x).strip() for x in (ir_sources.get('device_ids') or []) if not isinstance(x, bool)}

        if source.ca_id is not None and source.ca_id in ca_ids:
            return True
        if source.domain_id is not None and source.domain_id in domain_ids:
            return True
        if source.device_id is not None and str(source.device_id) in device_ids:
            return True
        for key, value in (
            ('user_ids', source.user_id),
            ('role_ids', source.role_id),
            ('organization_ids', source.organization_id),
            ('tls_ids', source.tls_id),
        ):
            if value is not None and value in (ir_sources.get(key) or []):
                return True
        return False

    @transaction.atomic
    def _create_instance(
        self,
        *,
        run: Workflow2Run,
        definition: Workflow2Definition,
        event: dict[str, Any],
        initial_vars: dict[str, Any] | None,
    ) -> Workflow2Instance:
        """Create one workflow instance for a matched definition."""
        return self.runtime.create_instance(
            run=run,
            definition=definition,
            event=event,
            initial_vars=initial_vars,
        )

    @transaction.atomic
    def _enqueue_job(self, *, instance: Workflow2Instance, kind: str) -> Workflow2Job:
        """Create a queued job for a workflow instance."""
        if instance.status != Workflow2Instance.STATUS_QUEUED:
            instance.status = Workflow2Instance.STATUS_QUEUED
            instance.status_reason = ''
            instance.status_message = ''
            instance.save(update_fields=['status', 'status_reason', 'status_message', 'updated_at'])

        job, _created = Workflow2Job.get_or_create_active(
            instance=instance,
            kind=kind,
            run_after=timezone.now(),
        )
        return job
