# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the workflow instance REST API."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from workflows2.compiler.compiler import compile_workflow_yaml
from workflows2.models import Workflow2Approval, Workflow2Definition, Workflow2Instance

User = get_user_model()

YAML = """
schema: trustpoint.workflow.v2
name: Instance API test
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
"""


@pytest.fixture
def definition() -> Workflow2Definition:
    """Return a stored definition the instances can point at."""
    ir = compile_workflow_yaml(YAML)
    return Workflow2Definition.objects.create(
        name='Instance API test',
        enabled=True,
        trigger_on=ir['trigger']['on'],
        yaml_text=YAML,
        ir_json=ir,
        ir_hash=ir['meta']['ir_hash'],
    )


def _instance(definition: Workflow2Definition, state: str) -> Workflow2Instance:
    return Workflow2Instance.objects.create(
        definition=definition,
        event_json={},
        status=state,
        current_step='review',
    )


def _client_with(*codenames: str) -> APIClient:
    """Return an authenticated client holding exactly the named permissions."""
    role, _created = Group.objects.get_or_create(name=f'Instance {codenames[0]}')
    role.permissions.set(Permission.objects.filter(codename__in=codenames))
    user = User.objects.create_user(username=f'inst-{codenames[0]}', password='testpass123', role=role)  # noqa: S106
    client = APIClient()
    client.force_authenticate(user=user)
    return client


@pytest.mark.django_db
class TestWorkflowInstanceApi:
    """An operator can unblock and abort instances without the browser."""

    def test_resume_paused_instance(self, definition: Workflow2Definition) -> None:
        """A paused instance goes back to the queue."""
        instance = _instance(definition, Workflow2Instance.STATUS_PAUSED)

        response = _client_with('manage_workflows').post(reverse('workflow2-instance-resume', args=[instance.pk]))

        assert response.status_code == status.HTTP_200_OK, response.data
        assert response.data['status'] == Workflow2Instance.STATUS_QUEUED

    def test_resume_rejects_a_waiting_instance(self, definition: Workflow2Definition) -> None:
        """An instance waiting for an approval is not resumable."""
        instance = _instance(definition, Workflow2Instance.STATUS_AWAITING)

        response = _client_with('manage_workflows').post(reverse('workflow2-instance-resume', args=[instance.pk]))

        assert response.status_code == status.HTTP_409_CONFLICT

    def test_stop_paused_instance(self, definition: Workflow2Definition) -> None:
        """Stopping keeps the instance from ever running again."""
        instance = _instance(definition, Workflow2Instance.STATUS_PAUSED)

        response = _client_with('manage_workflows').post(reverse('workflow2-instance-stop', args=[instance.pk]))

        assert response.status_code == status.HTTP_200_OK
        assert response.data['status'] == Workflow2Instance.STATUS_STOPPED

    def test_stop_rejects_a_running_instance(self, definition: Workflow2Definition) -> None:
        """Only errored or paused instances can be stopped; cancel is for the rest."""
        instance = _instance(definition, Workflow2Instance.STATUS_RUNNING)

        response = _client_with('manage_workflows').post(reverse('workflow2-instance-stop', args=[instance.pk]))

        assert response.status_code == status.HTTP_409_CONFLICT

    def test_cancel_expires_pending_approvals(self, definition: Workflow2Definition) -> None:
        """Cancelling an instance must not leave an approval waiting forever."""
        instance = _instance(definition, Workflow2Instance.STATUS_AWAITING)
        approval = Workflow2Approval.objects.create(instance=instance, step_id='review')

        response = _client_with('manage_workflows').post(reverse('workflow2-instance-cancel', args=[instance.pk]))

        assert response.status_code == status.HTTP_200_OK
        assert response.data['status'] == Workflow2Instance.STATUS_CANCELLED
        approval.refresh_from_db()
        assert approval.status == Workflow2Approval.STATUS_EXPIRED

    def test_requires_manage_workflows(self, definition: Workflow2Definition) -> None:
        """Approvers may decide approvals but not control instances."""
        instance = _instance(definition, Workflow2Instance.STATUS_PAUSED)

        response = _client_with('approve_workflows').post(reverse('workflow2-instance-resume', args=[instance.pk]))

        assert response.status_code == status.HTTP_403_FORBIDDEN

    def test_cancel_rejects_an_ended_instance(self, definition: Workflow2Definition) -> None:
        """A finished instance keeps its final status and cannot be rewritten."""
        instance = _instance(definition, Workflow2Instance.STATUS_APPROVED)

        response = _client_with('manage_workflows').post(reverse('workflow2-instance-cancel', args=[instance.pk]))

        assert response.status_code == status.HTTP_409_CONFLICT
        instance.refresh_from_db()
        assert instance.status == Workflow2Instance.STATUS_APPROVED
