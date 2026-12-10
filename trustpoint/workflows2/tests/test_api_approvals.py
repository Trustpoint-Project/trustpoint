# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the workflow run and approval REST API."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from workflows2.compiler.compiler import compile_workflow_yaml
from workflows2.models import Workflow2Approval, Workflow2Definition, Workflow2Instance, Workflow2Run

User = get_user_model()

YAML_APPROVAL = """
schema: trustpoint.workflow.v2
name: API approval test
enabled: true

trigger:
  on: workflows2.test
  sources:
    trustpoint: true

workflow:
  start: review
  steps:
    review:
      type: approval
      approved_outcome: approved
      rejected_outcome: rejected
      timeout_seconds: 600
"""


@pytest.fixture
def pending_approval() -> Workflow2Approval:
    """Create one workflow instance waiting for an approval decision."""
    ir = compile_workflow_yaml(YAML_APPROVAL)
    definition = Workflow2Definition.objects.create(
        name='API approval test',
        enabled=True,
        trigger_on=ir['trigger']['on'],
        yaml_text=YAML_APPROVAL,
        ir_json=ir,
        ir_hash=ir['meta']['ir_hash'],
    )
    instance = Workflow2Instance.objects.create(
        definition=definition,
        event_json={},
        status=Workflow2Instance.STATUS_AWAITING,
        current_step='review',
    )
    return Workflow2Approval.objects.create(instance=instance, step_id='review')


def _client_with(*codenames: str) -> APIClient:
    """Return an authenticated client holding exactly the named permissions."""
    role, _created = Group.objects.get_or_create(name=f'Workflow {codenames[0]}')
    role.permissions.set(Permission.objects.filter(codename__in=codenames))
    user = User.objects.create_user(username=f'wf-{codenames[0]}', password='testpass123', role=role)  # noqa: S106
    client = APIClient()
    client.force_authenticate(user=user)
    return client


@pytest.mark.django_db
class TestWorkflowApprovalApi:
    """An external approver can see the queue and decide without the browser."""

    def test_list_shows_the_pending_decision(self, pending_approval: Workflow2Approval) -> None:
        """The queue names the workflow and the step that is waiting."""
        response = _client_with('approve_workflows').get(reverse('workflow2-approval-list'))

        assert response.status_code == status.HTTP_200_OK
        entry = next(item for item in response.data['results'] if item['id'] == str(pending_approval.pk))
        assert entry['workflow'] == 'API approval test'
        assert entry['step_id'] == 'review'
        assert entry['status'] == Workflow2Approval.STATUS_PENDING

    def test_resolve_approves_and_continues(self, pending_approval: Workflow2Approval) -> None:
        """Approving updates the approval and finishes the waiting instance."""
        response = _client_with('approve_workflows').post(
            reverse('workflow2-approval-resolve', args=[pending_approval.pk]),
            {'decision': 'approved', 'comment': 'Looks good'},
            format='json',
        )

        assert response.status_code == status.HTTP_200_OK, response.data
        assert response.data['status'] == Workflow2Approval.STATUS_APPROVED
        assert response.data['decided_by'] == 'wf-approve_workflows'
        pending_approval.instance.refresh_from_db()
        assert pending_approval.instance.status == Workflow2Instance.STATUS_APPROVED

    def test_resolving_twice_is_a_conflict(self, pending_approval: Workflow2Approval) -> None:
        """A second decision must not silently overwrite the first one."""
        client = _client_with('approve_workflows')
        url = reverse('workflow2-approval-resolve', args=[pending_approval.pk])
        assert client.post(url, {'decision': 'approved'}, format='json').status_code == status.HTTP_200_OK

        second = client.post(url, {'decision': 'rejected'}, format='json')

        assert second.status_code == status.HTTP_409_CONFLICT

    def test_resolve_requires_approve_workflows(self, pending_approval: Workflow2Approval) -> None:
        """Workflow managers can read the queue but not decide for an approver."""
        response = _client_with('manage_workflows').post(
            reverse('workflow2-approval-resolve', args=[pending_approval.pk]),
            {'decision': 'approved'},
            format='json',
        )

        assert response.status_code == status.HTTP_403_FORBIDDEN

    def test_rejects_an_unknown_decision(self, pending_approval: Workflow2Approval) -> None:
        """Only approved and rejected are accepted."""
        response = _client_with('approve_workflows').post(
            reverse('workflow2-approval-resolve', args=[pending_approval.pk]),
            {'decision': 'maybe'},
            format='json',
        )

        assert response.status_code == status.HTTP_400_BAD_REQUEST


@pytest.mark.django_db
class TestWorkflowRunApi:
    """Runs are readable so an integration can tell whether its automation executed."""

    def test_list_requires_manage_workflows(self) -> None:
        """Reading runs is a workflow-management operation."""
        response = _client_with('approve_workflows').get(reverse('workflow2-run-list'))

        assert response.status_code == status.HTTP_403_FORBIDDEN

    def test_list_is_available_to_managers(self) -> None:
        """A workflow manager gets an empty, well-formed page."""
        response = _client_with('manage_workflows').get(reverse('workflow2-run-list'))

        assert response.status_code == status.HTTP_200_OK
        assert response.data['results'] == []

    def test_list_counts_instances_per_run(self, pending_approval: Workflow2Approval) -> None:
        """A run reports how many instances it spawned without one query per row."""
        run = Workflow2Run.objects.create(
            trigger_on='workflows2.test', event_json={}, status=Workflow2Run.STATUS_RUNNING
        )
        pending_approval.instance.run = run
        pending_approval.instance.save(update_fields=['run'])

        response = _client_with('manage_workflows').get(reverse('workflow2-run-list'))

        entry = next(item for item in response.data['results'] if item['id'] == str(run.pk))
        assert entry['instance_count'] == 1
        assert entry['trigger_on'] == 'workflows2.test'
