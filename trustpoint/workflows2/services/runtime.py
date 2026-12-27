# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Persist and advance Workflow 2 runtime state."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Any, ClassVar

from django.db import transaction
from django.utils import timezone

from request.cmp_transaction_state import CmpTransactionState
from workflows2.engine.context import RuntimeContext
from workflows2.engine.types import StepRun
from workflows2.models import (
    Workflow2Approval,
    Workflow2Definition,
    Workflow2Instance,
    Workflow2Job,
    Workflow2Run,
    Workflow2StepRun,
)
from workflows2.services.transitions import (
    WorkflowInstanceTransitionService,
    WorkflowRunTransitionService,
    save_instance_status,
)

if TYPE_CHECKING:
    from workflows2.engine.executor import WorkflowExecutor


@dataclass(frozen=True)
class StepResult:
    """Describe the result of advancing one workflow step."""

    run: StepRun
    terminal: bool


@dataclass(frozen=True)
class ApprovalResolutionResult:
    """Describe how an approval resolution affected workflow execution."""

    expired: bool = False
    continued: bool = False


class _NonRunnableInstanceError(ValueError):
    """Raised when a caller asks to execute an instance that must not run."""


class WorkflowRuntimeService:
    """Crash-resumable runtime (DB checkpointing).

    Policy (Modified B):
      - Step exceptions => instance.status = ERROR (retryable), keep current_step
      - Error is NOT treated as finalized in run aggregation (manual resume allowed)
      - Always persist a Workflow2StepRun row even on exception
    """

    _SET_STATUS_TO_INSTANCE_STATUS: ClassVar[dict[str, str]] = {
        'finished': Workflow2Instance.STATUS_FINISHED,
        'approved': Workflow2Instance.STATUS_APPROVED,
        'rejected': Workflow2Instance.STATUS_REJECTED,
        'timed_out': Workflow2Instance.STATUS_TIMED_OUT,
        'stopped': Workflow2Instance.STATUS_STOPPED,
        'paused': Workflow2Instance.STATUS_PAUSED,
    }

    def __init__(self, *, executor: WorkflowExecutor, max_steps_per_run: int = 200) -> None:
        """Initialize the runtime service with an executor and safety limit."""
        self.executor = executor
        self.max_steps_per_run = max_steps_per_run

    @transaction.atomic
    def recompute_run_status(self, run: Any) -> None:
        """Lock the aggregate before reading its current instance states."""
        run.refresh_from_db(from_queryset=Workflow2Run.objects.select_for_update())
        self._recompute_run(run)

    @transaction.atomic
    def create_instance(
        self,
        *,
        definition: Workflow2Definition,
        event: dict[str, Any],
        initial_vars: dict[str, Any] | None = None,
        run: Any | None = None,
    ) -> Workflow2Instance:
        """Create a new workflow instance positioned at `workflow.start`."""
        definition = Workflow2Definition.objects.select_for_update().get(pk=definition.pk)
        wf = (definition.ir_json or {}).get('workflow') or {}
        start = wf.get('start')
        if not isinstance(start, str) or not start:
            msg = 'Definition IR missing workflow.start'
            raise ValueError(msg)

        kwargs: dict[str, Any] = {
            'definition': definition,
            'event_json': event,
            'vars_json': initial_vars or {},
            'status': Workflow2Instance.STATUS_QUEUED,
            'current_step': start,
            'run_count': 0,
        }
        if run is not None:
            kwargs['run'] = run

        inst = Workflow2Instance.objects.create(**kwargs)
        self._recompute_run_if_present(inst)
        return inst

    def run_instance(self, instance: Workflow2Instance) -> Workflow2Instance:
        """Advance an instance until it blocks or reaches a terminal state."""
        while True:
            instance.refresh_from_db()

            if (
                WorkflowInstanceTransitionService.is_terminal(instance.status)
                or instance.status in WorkflowInstanceTransitionService.WAITING_STATUSES
            ):
                return instance

            if self.run_one_step(instance).terminal:
                instance.refresh_from_db()
                return instance

    @staticmethod
    def _raise_runtime_state_error(message: str) -> None:
        raise _NonRunnableInstanceError(message)

    @staticmethod
    def _raise_runtime_type_error(message: str) -> None:
        raise TypeError(message)

    @staticmethod
    def owns_job(claim: Workflow2Job | None) -> bool:
        """Check the worker claim while the instance row is locked."""
        return (
            claim is None
            or Workflow2Job.objects.select_for_update()
            .filter(
                pk=claim.pk,
                status=Workflow2Job.STATUS_RUNNING,
                locked_by=claim.locked_by,
            )
            .exists()
        )

    def _persist_run_one_step_failure(
        self,
        instance: Workflow2Instance,
        exc: Exception,
        *,
        expected_run_count: int | None = None,
        expected_step_id: str | None = None,
        claim: Workflow2Job | None = None,
    ) -> None:
        err = f'{type(exc).__name__}: {exc}'

        with transaction.atomic():
            instance = Workflow2Instance.objects.select_for_update().select_related('definition').get(id=instance.id)
            if (
                WorkflowInstanceTransitionService.is_terminal(instance.status)
                or instance.status in WorkflowInstanceTransitionService.WAITING_STATUSES
                or (expected_run_count is not None and int(instance.run_count) != expected_run_count)
                or (expected_step_id is not None and instance.current_step != expected_step_id)
                or not self.owns_job(claim)
            ):
                # Another actor advanced or stopped the instance while the step ran.
                return

            ir = instance.definition.ir_json if instance.definition_id else {}
            wf = (ir or {}).get('workflow') or {}
            steps_map = wf.get('steps') or {}

            step_id = instance.current_step or 'unknown'
            step = steps_map.get(step_id) if isinstance(steps_map, dict) else None
            step_type = 'unknown'
            if isinstance(step, dict):
                step_type = str(step.get('type') or 'unknown')

            run_index = int(instance.run_count) + 1

            Workflow2StepRun.objects.create(
                instance=instance,
                run_index=run_index,
                step_id=step_id,
                step_type=step_type,
                status='error',
                outcome='',
                next_step='',
                vars_delta={},
                output=None,
                error=err,
                created_at=timezone.now(),
            )

            instance.run_count = run_index
            WorkflowInstanceTransitionService.mark_error(instance, reason='runtime_error', message=err)
            save_instance_status(instance, extra_fields=['run_count'])

            self._recompute_run_if_present(instance)

    @staticmethod
    def _expire_pending_approval_if_needed(approval: Workflow2Approval) -> bool:
        if approval.status != Workflow2Approval.STATUS_PENDING:
            return approval.status == Workflow2Approval.STATUS_EXPIRED

        expires_at = approval.expires_at
        now = timezone.now()
        if expires_at is None or expires_at > now:
            return False

        updated = Workflow2Approval.objects.filter(
            id=approval.id,
            status=Workflow2Approval.STATUS_PENDING,
            expires_at__isnull=False,
            expires_at__lte=now,
        ).update(
            status=Workflow2Approval.STATUS_EXPIRED,
            decided_at=now,
            decided_by='',
            comment='',
        )
        if updated:
            approval.status = Workflow2Approval.STATUS_EXPIRED
            approval.decided_at = now
            approval.decided_by = ''
            approval.comment = ''
            return True

        approval.refresh_from_db(fields=['status', 'decided_at', 'decided_by', 'comment'])
        return approval.status == Workflow2Approval.STATUS_EXPIRED

    @staticmethod
    def load_approval_resolution_context(
        approval_id: Any,
        instance_id: Any,
    ) -> tuple[Workflow2Approval, Workflow2Instance]:
        """Lock the instance before its approval, matching cancellation."""
        inst = (
            Workflow2Instance.objects.select_for_update(of=('self',)).select_related('definition').get(id=instance_id)
        )
        approval = Workflow2Approval.objects.select_for_update().get(id=approval_id, instance_id=inst.pk)
        return approval, inst

    @staticmethod
    def _approval_step_params(*, inst: Workflow2Instance, approval: Workflow2Approval) -> dict[str, Any]:
        ir = inst.definition.ir_json
        wf = (ir or {}).get('workflow') or {}
        steps_map = wf.get('steps') or {}
        step = steps_map.get(approval.step_id)
        return (step.get('params') or {}) if isinstance(step, dict) else {}

    @staticmethod
    def _approval_outcome_next_step(
        *,
        inst: Workflow2Instance,
        approval: Workflow2Approval,
        selected_outcome: str,
    ) -> tuple[str | None, dict[str, Any]]:
        ir = inst.definition.ir_json
        wf = (ir or {}).get('workflow') or {}
        transitions = (wf.get('transitions') or {}).get(approval.step_id)

        if transitions is None:
            return None, {'selected_outcome': selected_outcome}

        if not isinstance(transitions, dict) or transitions.get('kind') != 'by_outcome':
            msg = 'Approval step transitions must be by_outcome'
            raise ValueError(msg)

        outcome_map = transitions.get('map') or {}
        if not isinstance(outcome_map, dict):
            msg = 'Invalid outcome map'
            raise TypeError(msg)

        next_step = outcome_map.get(selected_outcome)
        if next_step is None:
            return None, {'selected_outcome': selected_outcome}
        if not isinstance(next_step, str) or not next_step:
            msg = f"Invalid route for approval outcome '{selected_outcome}'"
            raise ValueError(msg)

        return next_step, {'selected_outcome': selected_outcome}

    def _approval_next_step(
        self,
        *,
        inst: Workflow2Instance,
        approval: Workflow2Approval,
        decision: str,
    ) -> tuple[str | None, dict[str, Any]]:
        params = self._approval_step_params(inst=inst, approval=approval)
        selected_outcome = params.get('approved_outcome') if decision == 'approved' else params.get('rejected_outcome')
        if not isinstance(selected_outcome, str) or not selected_outcome:
            msg = f"Approval step missing configured outcome for decision '{decision}'"
            raise ValueError(msg)

        next_step, payload = self._approval_outcome_next_step(
            inst=inst,
            approval=approval,
            selected_outcome=selected_outcome,
        )
        payload['decision'] = decision
        return next_step, payload

    def _resolve_pending_approval_locked(
        self,
        *,
        inst: Workflow2Instance,
        approval: Workflow2Approval,
        decision: str,
        decided_by: str | None,
        comment: str | None,
    ) -> bool:
        next_step, payload = self._approval_next_step(
            inst=inst,
            approval=approval,
            decision=decision,
        )

        approval.status = (
            Workflow2Approval.STATUS_APPROVED if decision == 'approved' else Workflow2Approval.STATUS_REJECTED
        )
        approval.decided_at = timezone.now()
        approval.decided_by = decided_by or ''
        approval.comment = comment or ''
        approval.save(update_fields=['status', 'decided_at', 'decided_by', 'comment'])

        run_index = int(inst.run_count) + 1
        terminal_decision = next_step is None
        next_step_id = next_step

        step_run_status = (
            'rejected'
            if terminal_decision and decision == 'rejected'
            else 'approved'
            if terminal_decision
            else 'continued'
        )
        payload.update(
            {
                'status': step_run_status,
                'next_step_id': next_step_id,
                'decided_by': decided_by,
                'comment': comment,
            }
        )
        self._create_approval_step_run(
            inst=inst,
            approval=approval,
            run_index=run_index,
            payload=payload,
        )
        self._apply_approval_result(
            inst=inst,
            run_index=run_index,
            next_step_id=next_step_id,
            terminal_decision=terminal_decision,
            decision=decision,
            status_reason=f'approval_{decision}' if terminal_decision else '',
            status_message=(comment or f'Approval {decision}.') if terminal_decision else '',
        )
        return not terminal_decision

    def record_approval_timeout_locked(self, *, inst: Workflow2Instance, approval: Workflow2Approval) -> bool:
        """Record a timed-out approval decision on an already-locked instance."""
        return self._apply_approval_timeout_locked(inst=inst, approval=approval)

    def _apply_approval_timeout_locked(self, *, inst: Workflow2Instance, approval: Workflow2Approval) -> bool:
        run_index = int(inst.run_count) + 1
        timeout_outcome = self._approval_timeout_outcome(inst=inst, approval=approval)
        next_step, payload = self._approval_outcome_next_step(
            inst=inst,
            approval=approval,
            selected_outcome=timeout_outcome,
        )
        terminal_decision = next_step is None
        payload.update(
            {
                'status': 'timed_out' if terminal_decision else 'continued',
                'decision': 'timed_out',
                'next_step_id': next_step,
                'decided_by': '',
                'comment': '',
            }
        )
        self._create_approval_step_run(
            inst=inst,
            approval=approval,
            run_index=run_index,
            payload=payload,
        )
        inst.run_count = run_index
        if terminal_decision:
            WorkflowInstanceTransitionService.mark_timed_out(
                inst,
                reason='approval_timed_out',
                message='Approval timed out.',
            )
        else:
            WorkflowInstanceTransitionService.mark_running(inst)
            inst.current_step = next_step or ''
        save_instance_status(inst, extra_fields=['run_count'])
        self._recompute_run_if_present(inst)
        return not terminal_decision

    def _approval_timeout_outcome(self, *, inst: Workflow2Instance, approval: Workflow2Approval) -> str:
        params = self._approval_step_params(inst=inst, approval=approval)
        timeout_outcome = params.get('timeout_outcome')
        if isinstance(timeout_outcome, str) and timeout_outcome.strip():
            return timeout_outcome.strip()
        return 'timed_out'

    @staticmethod
    def _create_approval_step_run(
        *,
        inst: Workflow2Instance,
        approval: Workflow2Approval,
        run_index: int,
        payload: dict[str, Any],
    ) -> None:
        Workflow2StepRun.objects.create(
            instance=inst,
            run_index=run_index,
            step_id=approval.step_id,
            step_type='approval',
            status=payload['status'],
            outcome=payload['selected_outcome'] or '',
            next_step=payload['next_step_id'] or '',
            vars_delta={},
            output={
                'decision': payload['decision'],
                'selected_outcome': payload['selected_outcome'],
                'comment': payload.get('comment') or '',
                'decided_by': payload.get('decided_by') or '',
            },
            error='',
            created_at=timezone.now(),
        )

    def _apply_approval_result(  # noqa: PLR0913
        self,
        *,
        inst: Workflow2Instance,
        run_index: int,
        next_step_id: str | None,
        terminal_decision: bool,
        decision: str,
        status_reason: str = '',
        status_message: str = '',
    ) -> None:
        inst.run_count = run_index
        if terminal_decision and decision == 'rejected':
            WorkflowInstanceTransitionService.mark_rejected(
                inst,
                reason=status_reason,
                message=status_message,
            )
        elif terminal_decision:
            WorkflowInstanceTransitionService.mark_approved(
                inst,
                reason=status_reason,
                message=status_message,
            )
        else:
            WorkflowInstanceTransitionService.mark_running(inst)
            inst.current_step = next_step_id or ''

        save_instance_status(inst, extra_fields=['run_count'])
        self._recompute_run_if_present(inst)

    def _apply_set_status_step(self, *, instance: Workflow2Instance, run: StepRun) -> None:
        instance_status = self._SET_STATUS_TO_INSTANCE_STATUS.get(run.status)
        if instance_status is None:
            msg = f'Unsupported set_status result: {run.status}'
            raise ValueError(msg)

        output = run.output if isinstance(run.output, dict) else {}
        reason = str(output.get('reason') or '')
        message = str(output.get('message') or '')

        instance.status = instance_status
        instance.status_reason = reason[:100]
        instance.status_message = message
        if run.status == 'paused':
            instance.current_step = run.next_step or ''
        else:
            instance.current_step = ''

    def run_one_step(  # noqa: C901, PLR0911, PLR0915
        self, instance: Workflow2Instance, *, claim: Workflow2Job | None = None
    ) -> StepResult:
        """Execute exactly one workflow step and persist the checkpoint."""
        expected_run_count: int | None = None
        expected_step_id: str | None = None
        try:
            with transaction.atomic():
                instance = (
                    Workflow2Instance.objects.select_for_update().select_related('definition').get(id=instance.id)
                )

                if (
                    WorkflowInstanceTransitionService.is_terminal(instance.status)
                    or instance.status in WorkflowInstanceTransitionService.WAITING_STATUSES
                    or not self.owns_job(claim)
                ):
                    msg = 'Instance is terminal/blocked; cannot run'
                    self._raise_runtime_state_error(msg)

                if not instance.current_step:
                    WorkflowInstanceTransitionService.mark_finished(instance)
                    save_instance_status(instance)
                    self._recompute_run_if_present(instance)
                    return StepResult(
                        run=StepRun(
                            run_index=int(instance.run_count) + 1,
                            step_id='(end)',
                            step_type='end',
                            status='finished',
                            outcome=None,
                            next_step=None,
                            vars_delta={},
                            output=None,
                            error=None,
                            created_at=timezone.now(),
                        ),
                        terminal=True,
                    )

                if instance.run_count >= self.max_steps_per_run:
                    message = f'Workflow exceeded the maximum of {self.max_steps_per_run} steps.'
                    WorkflowInstanceTransitionService.mark_error(
                        instance,
                        reason='max_steps_exceeded',
                        message=message,
                    )
                    save_instance_status(instance)
                    self._recompute_run_if_present(instance)
                    return StepResult(
                        run=StepRun(
                            run_index=int(instance.run_count) + 1,
                            step_id=instance.current_step,
                            step_type='limit',
                            status='error',
                            outcome=None,
                            next_step=None,
                            vars_delta={},
                            output=None,
                            error=message,
                            created_at=timezone.now(),
                        ),
                        terminal=True,
                    )

                ir = instance.definition.ir_json
                wf = (ir or {}).get('workflow') or {}
                steps_map = wf.get('steps') or {}
                transitions = wf.get('transitions') or {}

                step_id = instance.current_step
                step = steps_map.get(step_id)
                if not isinstance(step, dict):
                    msg = f'Missing step definition: {step_id}'
                    self._raise_runtime_type_error(msg)

                ctx = RuntimeContext(event=instance.event_json, vars=dict(instance.vars_json))
                run_index = int(instance.run_count) + 1
                expected_run_count = run_index - 1
                expected_step_id = step_id

            # Run the step outside the row lock: webhooks, email and HSM work must
            # not block approvals or the next worker for seconds or minutes.
            run = self.executor.execute_single_step(
                ir=ir,
                step_id=step_id,
                run_index=run_index,
                ctx=ctx,
                transitions=transitions.get(step_id),
            )

            with transaction.atomic():
                current = Workflow2Instance.objects.select_for_update().select_related('definition').get(id=instance.id)
                if (
                    WorkflowInstanceTransitionService.is_terminal(current.status)
                    or current.status in WorkflowInstanceTransitionService.WAITING_STATUSES
                    or int(current.run_count) != run_index - 1
                    or current.current_step != step_id
                    or not self.owns_job(claim)
                ):
                    # Another actor advanced or stopped the instance while the step ran.
                    # Keep its state; do not replay this result over it.
                    return StepResult(run=run, terminal=True)
                instance = current

                Workflow2StepRun.objects.create(
                    instance=instance,
                    run_index=run.run_index,
                    step_id=run.step_id,
                    step_type=run.step_type,
                    status=run.status,
                    outcome=run.outcome or '',
                    next_step=run.next_step or '',
                    vars_delta=run.vars_delta or {},
                    output=run.output,
                    error=run.error or '',
                    created_at=timezone.now(),
                )

                instance.vars_json = ctx.vars
                instance.run_count = run_index

                if run.status == 'awaiting':
                    self._ensure_approval(instance=instance, step_id=step_id)
                    WorkflowInstanceTransitionService.mark_waiting_for_approval(instance, step_id=step_id)
                    save_instance_status(instance, extra_fields=['vars_json', 'run_count'])
                    self._recompute_run_if_present(instance)
                    return StepResult(run=run, terminal=True)

                if run.status in self._SET_STATUS_TO_INSTANCE_STATUS:
                    self._apply_set_status_step(instance=instance, run=run)
                    save_instance_status(instance, extra_fields=['vars_json', 'run_count'])
                    self._recompute_run_if_present(instance)
                    return StepResult(run=run, terminal=True)

                if run.next_step is None:
                    WorkflowInstanceTransitionService.mark_finished(instance)
                    save_instance_status(instance, extra_fields=['vars_json', 'run_count'])
                    self._recompute_run_if_present(instance)
                    return StepResult(run=run, terminal=True)

                WorkflowInstanceTransitionService.mark_running(instance)
                instance.current_step = run.next_step or ''
                save_instance_status(instance, extra_fields=['vars_json', 'run_count'])
                self._recompute_run_if_present(instance)
                return StepResult(run=run, terminal=False)

        except _NonRunnableInstanceError:
            raise
        except Exception as e:
            self._persist_run_one_step_failure(
                instance,
                e,
                expected_run_count=expected_run_count,
                expected_step_id=expected_step_id,
                claim=claim,
            )
            raise

    def resolve_approval(
        self,
        *,
        approval: Workflow2Approval,
        decision: str,
        decided_by: str | None = None,
        comment: str | None = None,
    ) -> ApprovalResolutionResult:
        """Resolve an approval step and move the instance to its next state."""
        if decision not in {'approved', 'rejected'}:
            msg = "decision must be 'approved' or 'rejected'"
            raise ValueError(msg)

        expired = False
        continued = False
        with transaction.atomic():
            approval, inst = self.load_approval_resolution_context(
                approval.id,
                approval.instance_id,
            )

            if inst.status != Workflow2Instance.STATUS_AWAITING:
                msg = 'Instance must be awaiting to resolve approval'
                raise ValueError(msg)

            if self._expire_pending_approval_if_needed(approval):
                continued = self.record_approval_timeout_locked(inst=inst, approval=approval)
                expired = True
            elif approval.status != Workflow2Approval.STATUS_PENDING:
                msg = 'Approval is already resolved'
                raise ValueError(msg)
            else:
                continued = self._resolve_pending_approval_locked(
                    inst=inst,
                    approval=approval,
                    decision=decision,
                    decided_by=decided_by,
                    comment=comment,
                )

        return ApprovalResolutionResult(expired=expired, continued=continued)

    def _ensure_approval(self, *, instance: Workflow2Instance, step_id: str) -> Workflow2Approval:
        ir = instance.definition.ir_json
        wf = (ir or {}).get('workflow') or {}
        steps_map = wf.get('steps') or {}
        step = steps_map.get(step_id) or {}
        params = (step.get('params') or {}) if isinstance(step, dict) else {}

        timeout_seconds = params.get('timeout_seconds', None)
        expires_at = None
        if isinstance(timeout_seconds, int) and timeout_seconds > 0:
            expires_at = timezone.now() + timedelta(seconds=timeout_seconds)

        obj, created = Workflow2Approval.objects.get_or_create(
            instance=instance,
            step_id=step_id,
            defaults={'status': Workflow2Approval.STATUS_PENDING, 'expires_at': expires_at},
        )
        if not created and obj.status != Workflow2Approval.STATUS_PENDING:
            obj.status = Workflow2Approval.STATUS_PENDING
            obj.expires_at = expires_at
            obj.decided_at = None
            obj.decided_by = ''
            obj.comment = ''
            obj.save(update_fields=['status', 'expires_at', 'decided_at', 'decided_by', 'comment'])
        return obj

    def _recompute_run_if_present(self, instance: Workflow2Instance) -> None:
        run_id = getattr(instance, 'run_id', None)
        if not run_id:
            return

        run = Workflow2Run.objects.select_for_update().get(id=run_id)
        self._recompute_run(run)

    @staticmethod
    def _recompute_run(run: Any) -> None:
        insts = list(Workflow2Instance.objects.filter(run=run).only('status'))
        statuses = [i.status for i in insts]
        if not statuses:
            return

        run.status = WorkflowRunTransitionService.derive_status(statuses)
        run.finalized = WorkflowRunTransitionService.is_finalized(run.status)
        run.save(update_fields=['status', 'finalized', 'updated_at'])
        CmpTransactionState.sync_from_workflow2_run(run=run)


def expire_pending_approvals(*, limit: int = 100, drain_inline: bool = True) -> None:
    """Expire a bounded batch of due approvals and continue their instances once each.

    This runs from the worker, the recurring Django-Q sweep, and the approval
    pages, so a configured timeout fires even when nobody opens the UI. The limit
    keeps a page load from executing a large batch of workflows after downtime.
    """
    now = timezone.now()
    candidates = list(
        Workflow2Approval.objects.filter(
            status=Workflow2Approval.STATUS_PENDING,
            expires_at__isnull=False,
            expires_at__lte=now,
        )
        .order_by('expires_at')
        .values_list('id', 'instance_id')[:limit]
    )
    if not candidates:
        return

    from workflows2.engine.executor import WorkflowExecutor  # noqa: PLC0415
    from workflows2.services.dispatch import WorkflowDispatchService  # noqa: PLC0415

    executor = WorkflowExecutor()
    runtime = WorkflowRuntimeService(executor=executor)
    dispatch = WorkflowDispatchService(executor=executor)
    for approval_id, instance_id in candidates:
        with transaction.atomic():
            try:
                approval, inst = runtime.load_approval_resolution_context(approval_id, instance_id)
            except (Workflow2Approval.DoesNotExist, Workflow2Instance.DoesNotExist):
                continue
            if approval.status != Workflow2Approval.STATUS_PENDING:
                continue

            approval.status = Workflow2Approval.STATUS_EXPIRED
            approval.decided_at = now
            approval.decided_by = ''
            approval.comment = ''
            approval.save(update_fields=['status', 'decided_at', 'decided_by', 'comment'])

            if inst.status == Workflow2Instance.STATUS_AWAITING and inst.current_step == approval.step_id:
                continued = runtime.record_approval_timeout_locked(inst=inst, approval=approval)
                if continued:
                    dispatch.continue_instance(instance=inst, drain=drain_inline)
