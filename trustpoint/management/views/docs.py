# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for serving and building local documentation."""

import logging
import mimetypes
import time
from typing import Any
from urllib.parse import quote

from django.conf import settings
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import FileResponse, HttpRequest, HttpResponseBase, JsonResponse
from django.shortcuts import redirect
from django.views import View
from django_q.tasks import async_task

from trustpoint.views.base import UserPermissionRequiredMixin
from users.permissions import AppPermissions

logger = logging.getLogger(__name__)

BUILD_TIMEOUT_SECONDS = 300


class ServeLocalDocsView(LoginRequiredMixin, View):
    """View to serve local Sphinx documentation or fallback to ReadTheDocs."""

    def get(self, _request: HttpRequest, path: str = 'index.html') -> HttpResponseBase:
        """Serve the local documentation files."""
        if not path or path.endswith('/'):
            path += 'index.html'

        docs_dir = settings.BASE_DIR.parent / 'docs' / 'build' / 'html'
        file_path = (docs_dir / path).resolve()

        if docs_dir in file_path.parents and file_path.exists() and file_path.is_file():
            content_type, _ = mimetypes.guess_type(str(file_path))
            return FileResponse(file_path.open('rb'), content_type=content_type or 'application/octet-stream')

        # Sanitize the path for the external redirect to prevent injection
        safe_path = path.replace('\\', '/')
        safe_path = safe_path.split('?')[0].split('#')[0]
        safe_path = quote(safe_path, safe='/')

        return redirect(f'https://trustpoint.readthedocs.io/en/latest/{safe_path}')


class BuildDocsTriggerView(UserPermissionRequiredMixin, View):
    """Build local documentation on request."""

    permission_required = AppPermissions.MANAGE_SYSTEM_CONFIGURATION

    def post(self, _request: HttpRequest, *_args: Any, **_kwargs: Any) -> JsonResponse:
        """Handle POST request to build documentation."""
        lock_file = settings.MEDIA_ROOT / 'docs.building'

        if lock_file.exists() and (time.time() - lock_file.stat().st_mtime < BUILD_TIMEOUT_SECONDS):
            return JsonResponse({'status': 'running'})

        try:
            lock_file.touch()
            async_task(
                'management.tasks.build_docs_task',
                str(lock_file),
                timeout=BUILD_TIMEOUT_SECONDS + 60,
                ack_failure=True,
            )
            return JsonResponse({'status': 'started'}, status=202)
        except Exception:
            logger.exception('Failed to start documentation build.')
            if lock_file.exists():
                lock_file.unlink()
            return JsonResponse({'status': 'error', 'message': 'Failed to start documentation build.'}, status=500)

    def get(self, _request: HttpRequest, *_args: Any, **_kwargs: Any) -> JsonResponse:
        """It checks poll if the page is refreshed during a build."""
        lock_file = settings.MEDIA_ROOT / 'docs.building'
        if lock_file.exists() and (time.time() - lock_file.stat().st_mtime < BUILD_TIMEOUT_SECONDS):
            return JsonResponse({'status': 'running'})
        return JsonResponse({'status': 'finished'})
