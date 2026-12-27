# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from __future__ import annotations

from datetime import timedelta
from unittest.mock import DEFAULT, patch

from django.db import IntegrityError, transaction
from django.test import TestCase
from django.utils import timezone

from management.models.workflows2 import WorkflowExecutionConfig
from workflows2.compiler.compiler import compile_workflow_yaml
from workflows2.engine.executor import WorkflowExecutor
from workflows2.models import (
    Workflow2Definition,
    Workflow2Instance,
    Workflow2Job,
    Workflow2Run,
    Workflow2WorkerHeartbeat,
)
from workflows2.services.dispatch import EventSource, WorkflowDispatchService
from workflows2.services.runtime import WorkflowRuntimeService
from workflows2.services.worker import Workflow2DbWorker


YAML_TRUSTPOINT = """
schema: trustpoint.workflow.v2
name: TP device created
enabled: true

trigger:
  on: device.created
  sources:
    trustpoint: true

workflow:
  start: done_ok

  steps:
    done_ok:
      type: set
      vars: {}

  flow: []
"""

YAML_APPLY_FILTERED = """
schema: trustpoint.workflow.v2
name: Filtered workflow
enabled: true

trigger:
  on: device.created
  sources:
    trustpoint: true

apply:
  - compare:
      left: ${event.device.common_name}
      op: "=="
      right: "router-01"

workflow:
  start: done_ok

  steps:
    done_ok:
      type: set
      vars: {}

  flow: []
"""


class DispatchTests(TestCase):
    def _store_definition(self) -> Workflow2Definition:
        ir = compile_workflow_yaml(YAML_TRUSTPOINT)
        return Workflow2Definition.objects.create(
            name='TP device created',
            enabled=True,
            trigger_on=ir['trigger']['on'],
            yaml_text=YAML_TRUSTPOINT,
            ir_json=ir,
            ir_hash=ir['meta']['ir_hash'],
        )

    def test_dispatch_creates_instance_for_matching_trigger_sync(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.INLINE
        cfg.save()

        self._store_definition()

        svc = WorkflowDispatchService()
        with self.captureOnCommitCallbacks(execute=True):
            instances = svc.emit_event(
                on='device.created',
                event={'device': {'common_name': 'dev1'}},
                source=EventSource(trustpoint=True),
            )

        self.assertEqual(len(instances), 1)
        self.assertEqual(instances[0].definition.name, 'TP device created')
        instances[0].refresh_from_db()
        self.assertEqual(instances[0].status, Workflow2Instance.STATUS_FINISHED)

        # Single scheduling mechanism: jobs exist even in inline mode (they are just drained).
        self.assertGreaterEqual(Workflow2Job.objects.filter(instance=instances[0]).count(), 1)

    def test_dispatch_creates_instance_for_matching_trigger_db(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.WORKER
        cfg.save()

        self._store_definition()

        svc = WorkflowDispatchService()
        instances = svc.emit_event(
            on='device.created',
            event={'device': {'common_name': 'dev1'}},
            source=EventSource(trustpoint=True),
        )

        self.assertEqual(len(instances), 1)
        inst = instances[0]
        inst.refresh_from_db()

        # In worker mode, dispatch enqueues; instance is not executed yet.
        self.assertEqual(inst.status, Workflow2Instance.STATUS_QUEUED)
        self.assertEqual(Workflow2Job.objects.filter(instance=inst, status=Workflow2Job.STATUS_QUEUED).count(), 1)

        # Run worker once -> should execute and mark finished.
        runtime = WorkflowRuntimeService(executor=WorkflowExecutor())
        worker = Workflow2DbWorker(runtime=runtime, lease_seconds=5, batch_limit=5, worker_id='test-worker')
        stats = worker.tick()
        self.assertEqual(stats.claimed, 1)

        inst.refresh_from_db()
        self.assertEqual(inst.status, Workflow2Instance.STATUS_FINISHED)

    def test_dispatch_auto_mode_falls_back_to_inline_when_no_worker_is_alive(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.AUTO
        cfg.worker_stale_after_seconds = 30
        cfg.save()

        self._store_definition()

        svc = WorkflowDispatchService()
        with self.captureOnCommitCallbacks(execute=True):
            instances = svc.emit_event(
                on='device.created',
                event={'device': {'common_name': 'dev1'}},
                source=EventSource(trustpoint=True),
            )

        self.assertEqual(len(instances), 1)
        inst = instances[0]
        inst.refresh_from_db()
        self.assertEqual(inst.status, Workflow2Instance.STATUS_FINISHED)
        self.assertEqual(
            Workflow2Job.objects.filter(instance=inst, status=Workflow2Job.STATUS_QUEUED).count(),
            0,
        )

    def test_dispatch_auto_mode_keeps_queueing_when_worker_heartbeat_is_fresh(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.AUTO
        cfg.worker_stale_after_seconds = 30
        cfg.save()

        self._store_definition()
        Workflow2WorkerHeartbeat.beat('live-worker')

        svc = WorkflowDispatchService()
        instances = svc.emit_event(
            on='device.created',
            event={'device': {'common_name': 'dev1'}},
            source=EventSource(trustpoint=True),
        )

        self.assertEqual(len(instances), 1)
        inst = instances[0]
        inst.refresh_from_db()
        self.assertEqual(inst.status, Workflow2Instance.STATUS_QUEUED)
        self.assertEqual(Workflow2Job.objects.filter(instance=inst, status=Workflow2Job.STATUS_QUEUED).count(), 1)

    def test_replayed_event_drains_jobs_a_time_capped_inline_drain_left_behind(self) -> None:
        """A retried device request must resume jobs the earlier inline drain abandoned."""
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.INLINE
        cfg.save()

        self._store_definition()
        svc = WorkflowDispatchService()
        event = {'device': {'common_name': 'dev1'}}
        svc.emit_event(
            on='device.created',
            event=event,
            source=EventSource(trustpoint=True),
            idempotency_key='retry-1',
        )

        with patch.object(WorkflowDispatchService, 'drain_pending_jobs_if_inline') as drain:
            instances = svc.emit_event(
                on='device.created',
                event=event,
                source=EventSource(trustpoint=True),
                idempotency_key='retry-1',
            )

        drain.assert_called_once_with(run_id=str(instances[0].run_id))

    def test_drain_pending_jobs_if_inline_processes_existing_backlog_when_auto_has_no_worker(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.WORKER
        cfg.save()

        self._store_definition()
        svc = WorkflowDispatchService()
        first = svc.emit_event(
            on='device.created',
            event={'device': {'common_name': 'dev1'}},
            source=EventSource(trustpoint=True),
        )[0]
        second = svc.emit_event(
            on='device.created',
            event={'device': {'common_name': 'dev2'}},
            source=EventSource(trustpoint=True),
        )[0]

        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual(first.status, Workflow2Instance.STATUS_QUEUED)
        self.assertEqual(second.status, Workflow2Instance.STATUS_QUEUED)

        cfg.mode = WorkflowExecutionConfig.Mode.AUTO
        cfg.worker_stale_after_seconds = 30
        cfg.save()

        with self.captureOnCommitCallbacks(execute=True):
            drained = svc.drain_pending_jobs_if_inline()

        self.assertTrue(drained)
        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual(first.status, Workflow2Instance.STATUS_FINISHED)
        self.assertEqual(second.status, Workflow2Instance.STATUS_FINISHED)
        self.assertEqual(Workflow2Job.objects.filter(status=Workflow2Job.STATUS_QUEUED).count(), 0)

    def test_drain_pending_jobs_if_inline_is_noop_when_worker_is_alive_in_auto_mode(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.WORKER
        cfg.save()

        self._store_definition()
        svc = WorkflowDispatchService()
        inst = svc.emit_event(
            on='device.created',
            event={'device': {'common_name': 'dev1'}},
            source=EventSource(trustpoint=True),
        )[0]

        Workflow2WorkerHeartbeat.beat('live-worker')
        cfg.mode = WorkflowExecutionConfig.Mode.AUTO
        cfg.worker_stale_after_seconds = 30
        cfg.save()

        drained = svc.drain_pending_jobs_if_inline()

        self.assertFalse(drained)
        inst.refresh_from_db()
        self.assertEqual(inst.status, Workflow2Instance.STATUS_QUEUED)

    def test_dispatch_ignores_non_matching_trigger(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.WORKER
        cfg.save()

        self._store_definition()

        svc = WorkflowDispatchService()
        instances = svc.emit_event(
            on='device.updated',
            event={'device': {'common_name': 'dev1'}},
            source=EventSource(trustpoint=True),
        )

        self.assertEqual(instances, [])

    def test_dispatch_skips_definition_when_apply_conditions_do_not_match(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.WORKER
        cfg.save()

        ir = compile_workflow_yaml(YAML_APPLY_FILTERED)
        Workflow2Definition.objects.create(
            name='Filtered workflow',
            enabled=True,
            trigger_on=ir['trigger']['on'],
            yaml_text=YAML_APPLY_FILTERED,
            ir_json=ir,
            ir_hash=ir['meta']['ir_hash'],
        )

        svc = WorkflowDispatchService()
        instances = svc.emit_event(
            on='device.created',
            event={'device': {'common_name': 'switch-02'}},
            source=EventSource(trustpoint=True),
        )

        self.assertEqual(instances, [])
        self.assertEqual(Workflow2Run.objects.count(), 0)

    def test_dispatch_uses_compiled_enabled_state_as_runtime_source_of_truth(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.WORKER
        cfg.save()

        disabled_yaml = YAML_TRUSTPOINT.replace('enabled: true', 'enabled: false', 1)
        ir = compile_workflow_yaml(disabled_yaml)
        Workflow2Definition.objects.create(
            name='Disabled in IR',
            enabled=True,
            trigger_on=ir['trigger']['on'],
            yaml_text=disabled_yaml,
            ir_json=ir,
            ir_hash=ir['meta']['ir_hash'],
        )

        svc = WorkflowDispatchService()
        instances = svc.emit_event(
            on='device.created',
            event={'device': {'common_name': 'dev1'}},
            source=EventSource(trustpoint=True),
        )

        self.assertEqual(instances, [])
        self.assertEqual(Workflow2Run.objects.count(), 0)

    def test_emit_event_without_definitions_does_not_create_run(self) -> None:
        """No matching enabled workflow means no run row at all."""
        svc = WorkflowDispatchService()
        instances = svc.emit_event(
            on='device.created',
            event={'device': {'common_name': 'dev1'}},
            source=EventSource(trustpoint=True),
        )
        self.assertEqual(instances, [])
        self.assertEqual(Workflow2Run.objects.count(), 0)

    def test_emit_event_outcome_returns_none_without_persisting_run(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.WORKER
        cfg.save()

        svc = WorkflowDispatchService()
        outcome = svc.emit_event_outcome(
            on='device.created',
            event={'device': {'common_name': 'dev1'}},
            source=EventSource(trustpoint=True),
        )

        self.assertIsNone(outcome)
        self.assertEqual(Workflow2Run.objects.count(), 0)

    def test_workflow2run_unique_idempotency_constraint_rejects_duplicate_non_empty_key(self) -> None:
        Workflow2Run.objects.create(
            trigger_on='device.created',
            event_json={'x': 1},
            source_json={'trustpoint': True},
            idempotency_key='same-key',
        )

        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                Workflow2Run.objects.create(
                    trigger_on='device.created',
                    event_json={'x': 2},
                    source_json={'trustpoint': True},
                    idempotency_key='same-key',
                )

    def test_get_or_create_run_recovers_from_key_collision(self) -> None:
        """A losing insert returns the existing run without breaking the transaction."""
        existing = Workflow2Run.objects.create(
            trigger_on='device.created',
            event_json={'x': 1},
            source_json={'trustpoint': True},
            idempotency_key='same-key',
        )
        svc = WorkflowDispatchService()
        # Miss the competing row initially, then use real SQL for the fallback lookup.
        with patch.object(
            svc,
            '_get_idempotent_run',
            wraps=svc._get_idempotent_run,
            side_effect=[None, DEFAULT],
        ):
            run = svc.get_or_create_run(
                on='device.created',
                event={'x': 2},
                source=EventSource(trustpoint=True),
                idempotency_key='same-key',
            )

        self.assertEqual(run.pk, existing.pk)
        self.assertEqual(run.event_json, {'x': 1})
        self.assertEqual(Workflow2Run.objects.count(), 1)

    def test_workflow2run_unique_idempotency_constraint_allows_blank_keys(self) -> None:
        Workflow2Run.objects.create(
            trigger_on='device.created',
            event_json={'x': 1},
            source_json={'trustpoint': True},
            idempotency_key='',
        )
        Workflow2Run.objects.create(
            trigger_on='device.created',
            event_json={'x': 2},
            source_json={'trustpoint': True},
            idempotency_key='',
        )

        self.assertEqual(
            Workflow2Run.objects.filter(trigger_on='device.created', idempotency_key='').count(),
            2,
        )

    def test_release_run_idempotency_releases_finalized_run_key(self) -> None:
        svc = WorkflowDispatchService()
        first = Workflow2Run.objects.create(
            trigger_on='device.created',
            event_json={'x': 1},
            source_json={'trustpoint': True},
            idempotency_key='same-key',
            status=Workflow2Run.STATUS_FINISHED,
            finalized=True,
        )

        svc.release_run_idempotency(run_id=first.id)

        first.refresh_from_db()
        self.assertEqual(first.idempotency_key, '')

        second = svc.get_or_create_run(
            on='device.created',
            event={'x': 2},
            source=EventSource(trustpoint=True),
            idempotency_key='same-key',
        )
        self.assertNotEqual(first.id, second.id)
        self.assertEqual(second.idempotency_key, 'same-key')

    def test_workflow2job_unique_active_constraint_rejects_duplicate_active_job(self) -> None:
        definition = self._store_definition()
        runtime = WorkflowRuntimeService(executor=WorkflowExecutor())
        instance = runtime.create_instance(definition=definition, event={'device': {'common_name': 'dev1'}})

        Workflow2Job.objects.create(
            instance=instance,
            kind=Workflow2Job.KIND_RUN,
            status=Workflow2Job.STATUS_QUEUED,
        )

        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                Workflow2Job.objects.create(
                    instance=instance,
                    kind=Workflow2Job.KIND_RUN,
                    status=Workflow2Job.STATUS_RUNNING,
                )

    def test_continue_instance_reuses_existing_active_job(self) -> None:
        cfg = WorkflowExecutionConfig.load()
        cfg.mode = WorkflowExecutionConfig.Mode.WORKER
        cfg.save()

        definition = self._store_definition()
        runtime = WorkflowRuntimeService(executor=WorkflowExecutor())
        instance = runtime.create_instance(definition=definition, event={'device': {'common_name': 'dev1'}})
        existing = Workflow2Job.objects.create(
            instance=instance,
            kind=Workflow2Job.KIND_RUN,
            status=Workflow2Job.STATUS_QUEUED,
        )

        svc = WorkflowDispatchService()
        job = svc.continue_instance(instance=instance)

        self.assertEqual(job.id, existing.id)
        self.assertEqual(
            Workflow2Job.objects.filter(
                instance=instance,
                status__in=[Workflow2Job.STATUS_QUEUED, Workflow2Job.STATUS_RUNNING],
            ).count(),
            1,
        )

    def test_emit_event_outcome_returns_exact_run_from_dispatch_call(self) -> None:
        definition = self._store_definition()
        now = timezone.now()

        expected_run = Workflow2Run.objects.create(
            trigger_on='device.created',
            event_json={'x': 1},
            source_json={'trustpoint': True},
            idempotency_key='',
            status=Workflow2Run.STATUS_FINISHED,
            finalized=True,
            created_at=now,
        )
        expected_instance = Workflow2Instance.objects.create(
            definition=definition,
            run=expected_run,
            event_json={'x': 1},
            vars_json={},
            status=Workflow2Instance.STATUS_FINISHED,
        )

        Workflow2Run.objects.create(
            trigger_on='device.created',
            event_json={'x': 2},
            source_json={'trustpoint': True},
            idempotency_key='',
            status=Workflow2Run.STATUS_ERROR,
            finalized=False,
            created_at=now + timedelta(seconds=1),
        )

        svc = WorkflowDispatchService()
        with patch.object(
            WorkflowDispatchService,
            '_emit_event_internal',
            return_value=(expected_run, [expected_instance]),
        ):
            outcome = svc.emit_event_outcome(
                on='device.created',
                event={'device': {'common_name': 'dev1'}},
                source=EventSource(trustpoint=True),
            )

        self.assertIsNotNone(outcome)
        self.assertEqual(outcome.run.id, expected_run.id)
        self.assertEqual(outcome.instances[0].run_id, expected_run.id)
        self.assertEqual(outcome.status, 'completed')
