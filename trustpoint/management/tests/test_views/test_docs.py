# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Permission tests for the local documentation build trigger."""

from http import HTTPStatus
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse


@pytest.mark.django_db
def test_build_docs_requires_system_configuration_permission(client: Client) -> None:
    """A signed-in user without management permission cannot start a build."""
    user = get_user_model().objects.create_user(username='docs-viewer', password='testpass123')
    client.force_login(user)

    response = client.post(reverse('management:trigger_build_docs'))

    assert response.status_code == HTTPStatus.FORBIDDEN


@pytest.mark.django_db
def test_build_docs_allowed_user_starts_build(client: Client, admin_user: Any, settings: Any, tmp_path: Path) -> None:
    """An authorized user can still trigger the build."""
    settings.MEDIA_ROOT = tmp_path
    client.force_login(admin_user)

    with patch('management.views.docs.async_task') as enqueue:
        response = client.post(reverse('management:trigger_build_docs'))

    assert response.status_code == HTTPStatus.ACCEPTED
    assert response.json() == {'status': 'started'}
    enqueue.assert_called_once()


@pytest.mark.django_db
def test_build_docs_failure_returns_generic_error(
    client: Client, admin_user: Any, settings: Any, tmp_path: Path
) -> None:
    """Internal build errors are logged, not returned to the client, and the lock is cleared."""
    settings.MEDIA_ROOT = tmp_path
    client.force_login(admin_user)

    with patch('management.views.docs.async_task', side_effect=RuntimeError('secret /srv/path')):
        response = client.post(reverse('management:trigger_build_docs'))

    assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
    assert response.json() == {'status': 'error', 'message': 'Failed to start documentation build.'}
    assert b'secret' not in response.content
    assert not (tmp_path / 'docs.building').exists()
