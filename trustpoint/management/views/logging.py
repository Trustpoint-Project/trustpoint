# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Logging setting specific views."""

from __future__ import annotations

import datetime as dt
import os
import re
import tarfile
import zipfile
from contextlib import ExitStack
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryFile
from typing import TYPE_CHECKING, Any

from django.http import FileResponse, Http404, HttpResponse
from django.shortcuts import render
from django.views.generic import TemplateView, View
from django.views.generic.base import RedirectView
from django.views.generic.list import ListView
from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import BasePermission
from rest_framework.response import Response
from trustpoint_core.archiver import ArchiveFormat

from management.serializer.logging import LoggingSerializer
from trustpoint.logger import LoggerMixin
from trustpoint.page_context import PageContextMixin
from trustpoint.settings import DATE_FORMAT, LOG_DIR_PATH
from trustpoint.views.base import SortableTableFromListMixin, UserPermissionRequiredMixin
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from django.http import HttpRequest
    from rest_framework.request import Request


_LOG_FILENAME_RE = re.compile(r'^trustpoint\.log(?:\.\d+)?$')
# Timestamps are needed only from the first and last entries, not the whole file.
_LOG_DATE_SCAN_BYTES = 64 * 1024
# The in-browser viewer shows the newest part of a rotated log, not all of it.
_LOG_DETAIL_MAX_BYTES = 256 * 1024

_CONTROL_CHAR_THRESHOLD = 32


def _secure_log_filename(filename: str) -> str:
    """Secure a log filename by removing any potentially dangerous characters.

    Args:
        filename: The filename to secure

    Returns:
        The secured filename with dangerous characters removed

    Raises:
        Http404: If the filename is invalid
    """
    if not isinstance(filename, str) or not filename:
        exc_msg = f'Invalid filename: {filename}'
        raise Http404(exc_msg)

    if '\x00' in filename or any(ord(c) < _CONTROL_CHAR_THRESHOLD for c in filename):
        exc_msg = f'Invalid filename: {filename}'
        raise Http404(exc_msg)

    for sep in (os.sep, os.path.altsep, '/', '\\'):
        if sep:
            filename = filename.replace(sep, '')

    filename = filename.replace('..', '').replace('~', '').replace(':', '')

    if not filename:
        exc_msg = 'Invalid filename after sanitization'
        raise Http404(exc_msg)

    return filename


def _validate_log_filename(filename: str) -> Path:
    """Validate a log filename and return the resolved path if valid.

    Args:
        filename: The filename to validate

    Returns:
        The resolved Path object if valid

    Raises:
        Http404: If the filename is invalid or not found
    """
    secured_filename = _secure_log_filename(filename)

    if not _LOG_FILENAME_RE.match(secured_filename):
        exc_msg = 'Invalid filename.'
        raise Http404(exc_msg)

    resolved_log_dir = LOG_DIR_PATH.resolve()

    for file_path in resolved_log_dir.iterdir():
        if file_path.is_file() and file_path.name == secured_filename:
            return file_path

    exc_msg = 'Log file not found.'
    raise Http404(exc_msg)


class IndexView(RedirectView):
    """Index view."""

    permanent = True
    pattern_name = 'management:language'


def language(request: HttpRequest) -> HttpResponse:
    """Handle language Configuration.

    Returns: HTTPResponse
    """
    context = {'page_category': 'management', 'page_name': 'language'}
    return render(request, 'management/language.html', context=context)


# ------------------------------------------------------- Logging ------------------------------------------------------


@lru_cache(maxsize=256)
def _read_log_date_range(
    log_file_path: str,
    _mtime_ns: int,
    _size: int,
) -> tuple[dt.datetime | None, dt.datetime | None]:
    """Read one log file version once; the mtime and size are the cache key."""
    date_regex = re.compile(r'\b\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\b')
    with Path(log_file_path).open('rb') as log_file:
        head = log_file.read(_LOG_DATE_SCAN_BYTES).decode('utf-8', errors='backslashreplace')
        log_file.seek(0, os.SEEK_END)
        size = log_file.tell()
        if size > _LOG_DATE_SCAN_BYTES:
            log_file.seek(-_LOG_DATE_SCAN_BYTES, os.SEEK_END)
            tail = log_file.read().decode('utf-8', errors='backslashreplace')
        else:
            tail = head

    head_matches = date_regex.findall(head)
    tail_matches = date_regex.findall(tail) or head_matches
    if not head_matches and not tail_matches:
        return None, None

    first_date = dt.datetime.strptime(head_matches[0], DATE_FORMAT).replace(tzinfo=dt.UTC) if head_matches else None
    last_date = dt.datetime.strptime(tail_matches[-1], DATE_FORMAT).replace(tzinfo=dt.UTC) if tail_matches else None
    return first_date, last_date


class LoggingFilesTableView(  # type: ignore[misc]
    UserPermissionRequiredMixin,
    PageContextMixin,
    LoggerMixin,
    SortableTableFromListMixin,
    ListView[Any],
):
    """View to display all log files in the log directory in a table."""

    http_method_names = ('get',)

    template_name = 'management/logging/logging_files.html'
    context_object_name = 'log_files'
    default_sort_param = '-updated_at'
    paginate_by = 50
    permission_required = AppPermissions.VIEW_SYSTEM_LOGS

    page_category = 'management'
    page_name = 'logging'

    @staticmethod
    def _get_first_and_last_entry_date(
        log_file_path: Path,
    ) -> tuple[dt.datetime | None, dt.datetime | None]:
        try:
            stat = log_file_path.stat()
        except OSError:
            return None, None
        return _read_log_date_range(str(log_file_path), stat.st_mtime_ns, stat.st_size)

    def get_queryset(self) -> list[dict[str, str | dt.datetime | None]]:  # type: ignore[override]
        """Gets a queryset of all valid Trustpoint log files in the log directory."""
        file_data_list = []
        for log_file_path in LOG_DIR_PATH.iterdir():
            if not log_file_path.is_file() or not _LOG_FILENAME_RE.match(log_file_path.name):
                continue
            first_date, last_date = self._get_first_and_last_entry_date(log_file_path)
            file_data_list.append(
                {
                    'filename': log_file_path.name,
                    'created_at': first_date,
                    'updated_at': last_date,
                }
            )

        queryset: list[dict[str, str | dt.datetime | None]] = [data for data in file_data_list if data]
        sort_param = self.request.GET.get('sort', self.default_sort_param)
        return self._sort_list_of_dicts(queryset, sort_param)


class LoggingFilesDetailsView(UserPermissionRequiredMixin, PageContextMixin, LoggerMixin, TemplateView):
    """Log file detail view, allows to view the content of a single log file without download."""

    http_method_names = ('get',)

    template_name = 'management/logging/logging_files_details.html'
    log_directory = LOG_DIR_PATH

    permission_required = AppPermissions.VIEW_SYSTEM_LOGS

    page_category = 'settings'
    page_name = 'logging'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Get the context data for the view."""
        context = super().get_context_data(**kwargs)
        log_filename = self.kwargs.get('filename')

        try:
            resolved_path = _validate_log_filename(log_filename)
            with resolved_path.open('rb') as log_file:
                log_file.seek(0, os.SEEK_END)
                truncated = log_file.tell() > _LOG_DETAIL_MAX_BYTES
                if truncated:
                    log_file.seek(-_LOG_DETAIL_MAX_BYTES, os.SEEK_END)
                else:
                    log_file.seek(0)
                content = log_file.read().decode('utf-8', errors='backslashreplace')
            if truncated:
                content = f'[showing the last {_LOG_DETAIL_MAX_BYTES // 1024} KiB]\n{content}'
            context['log_content'] = content
        except Http404:
            context['log_content'] = 'Log-File not found.'

        return context


class LoggingFilesDownloadView(UserPermissionRequiredMixin, PageContextMixin, LoggerMixin, TemplateView):
    """View to download a single log file."""

    http_method_names = ('get',)

    permission_required = AppPermissions.VIEW_SYSTEM_LOGS

    page_category = 'settings'
    page_name = 'logging'

    def get(self, *_args: Any, **kwargs: Any) -> HttpResponse:
        """The HTTP GET method for the view."""
        filename = kwargs.get('filename')
        if not filename:
            msg = 'Filename not provided.'
            raise Http404(msg)

        resolved_path = _validate_log_filename(filename)

        # Stream the file so a large rotated log does not have to fit in memory.
        return FileResponse(  # type: ignore[return-value]  # FileResponse is a valid Django response.
            resolved_path.open('rb'),
            as_attachment=True,
            filename=resolved_path.name,
            content_type='text/plain',
        )


class LoggingFilesDownloadMultipleView(UserPermissionRequiredMixin, PageContextMixin, LoggerMixin, View):
    """View to download multiple log files as a single archive."""

    http_method_names = ('get',)
    permission_required = AppPermissions.VIEW_SYSTEM_LOGS
    page_category = 'settings'
    page_name = 'logging'

    @classmethod
    def get(cls, *_args: Any, **kwargs: Any) -> FileResponse:
        """The HTTP GET method for the view."""
        archive_format = kwargs.get('archive_format')
        filenames = kwargs.get('filenames')

        # These should never happen, due to the regex in the urls.py (re_path). ----------------------------------------
        if not archive_format or not filenames:
            exc_msg = 'Log files not found.'
            raise Http404(exc_msg)
        if archive_format not in ['zip', 'tar.gz']:
            exc_msg = 'Invalid archive format specified.'
            raise Http404(exc_msg)
        # --------------------------------------------------------------------------------------------------------------

        filenames = [filename for filename in filenames.split('/') if filename]

        valid_log_files: list[tuple[str, Path]] = []
        for filename in filenames:
            try:
                resolved_path = _validate_log_filename(filename)
                valid_log_files.append((filename, resolved_path))
            except Http404 as exc:
                exc_msg = f'Invalid filename: {filename}'
                raise Http404(exc_msg) from exc

        selected_format = ArchiveFormat.ZIP if archive_format == 'zip' else ArchiveFormat.TAR_GZ
        with ExitStack() as stack:
            output = stack.enter_context(TemporaryFile())
            if selected_format == ArchiveFormat.ZIP:
                with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
                    for filename, path in valid_log_files:
                        archive.write(path, arcname=filename)
            else:
                with tarfile.open(fileobj=output, mode='w:gz') as archive_tar:
                    for filename, path in valid_log_files:
                        archive_tar.add(path, arcname=filename)
            output.seek(0)
            response = FileResponse(
                output,
                as_attachment=True,
                filename=f'trustpoint-logs{selected_format.file_extension}',
                content_type=selected_format.mime_type,
            )
            stack.pop_all()  # FileResponse now owns the file.
            return response


class CanManageLogging(BasePermission):
    """Enforce dedicated log access permissions for the API."""

    def has_permission(self, request: Request, view: Any) -> bool:
        """Require log access and management permission for deletion."""
        return bool(
            request.user
            and request.user.is_authenticated
            and request.user.has_perm(AppPermissions.VIEW_SYSTEM_LOGS)
            and (view.action != 'delete' or request.user.has_perm(AppPermissions.MANAGE_SYSTEM_CONFIGURATION))
        )


@extend_schema(tags=['Logging'])
class LoggingViewSet(viewsets.GenericViewSet[Any]):
    """ViewSet for managing Backup instances.

    Supports standard CRUD operations such as list, retrieve,
    create, update, and delete.
    """

    serializer_class = LoggingSerializer
    permission_classes = (CanManageLogging,)
    filter_backends = ()

    @action(detail=False, methods=['get'])
    def list_files(self, _request: Request) -> Response:
        """Retrieve detailed info for all log files."""
        if not LOG_DIR_PATH.exists():
            return Response({'error': 'Log files not found'}, status=status.HTTP_404_NOT_FOUND)

        files_info = []
        all_files = [file.name for file in LOG_DIR_PATH.iterdir()]
        valid_log_files = [f for f in all_files if re.compile(r'^trustpoint\.log(?:\.\d+)?$').match(f)]
        for filename in valid_log_files:
            file_path = LOG_DIR_PATH / Path(filename)
            if file_path.is_file():
                stat = file_path.stat()
                files_info.append(
                    {
                        'name': filename,
                        'size': stat.st_size,
                        'modified': dt.datetime.fromtimestamp(stat.st_mtime, tz=dt.UTC),
                    }
                )

        serializer = self.get_serializer(files_info, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=['get'], url_path=r'download/(?P<file_name>[^/]+)')
    def download(self, _request: Request, file_name: str) -> FileResponse | Response:
        """Download a log file by name.

        /logs/download/trustpoint.log/
        """
        if not file_name:
            return Response({'error': "Missing 'file_name' path parameter"}, status=status.HTTP_400_BAD_REQUEST)

        if not _LOG_FILENAME_RE.match(file_name):
            return Response({'error': 'Invalid file name'}, status=status.HTTP_400_BAD_REQUEST)

        log_root = LOG_DIR_PATH.resolve()
        file_path = (log_root / Path(file_name).name).resolve()
        if log_root not in file_path.parents:
            return Response({'error': 'Invalid file name'}, status=status.HTTP_400_BAD_REQUEST)

        if not file_path.exists() or not file_path.is_file():
            return Response({'error': 'File not found'}, status=status.HTTP_404_NOT_FOUND)

        return FileResponse(file_path.open('rb'), as_attachment=True, filename=file_path.name)

    @action(detail=False, methods=['delete'], url_path=r'delete/(?P<file_name>[^/]+)')
    def delete(self, _request: Request, file_name: str) -> Response:
        """Delete a log file by name.

        DELETE /logs/delete/trustpoint.log/
        """
        if not file_name:
            return Response({'error': 'File name is required'}, status=status.HTTP_400_BAD_REQUEST)

        # Validate file name against allowed log file pattern
        if not re.compile(r'^trustpoint\.log(?:\.\d+)?$').match(file_name):
            return Response({'error': 'Invalid file name'}, status=status.HTTP_400_BAD_REQUEST)

        # Prevent path traversal by restricting to a filename within LOG_DIR_PATH
        safe_file_name = Path(file_name).name
        log_root = LOG_DIR_PATH.resolve()
        file_path = (log_root / safe_file_name).resolve()

        # Ensure the resolved file path is within the log directory
        if log_root not in file_path.parents:
            return Response({'error': 'Invalid file name'}, status=status.HTTP_400_BAD_REQUEST)

        if not file_path.exists() or not file_path.is_file():
            return Response({'error': 'File not found'}, status=status.HTTP_404_NOT_FOUND)

        try:
            file_path.unlink()
            return Response({'message': f"File '{safe_file_name}' deleted successfully"}, status=status.HTTP_200_OK)
        except Exception:  # noqa: BLE001
            return Response(
                {'error': 'An internal error occurred while deleting the file.'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
