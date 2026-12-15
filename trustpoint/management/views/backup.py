# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Django backup view."""

import datetime as dt
import tarfile
import zipfile
from contextlib import ExitStack
from pathlib import Path
from shutil import copyfileobj
from tempfile import TemporaryFile
from typing import Any, BinaryIO, ClassVar
from uuid import uuid4

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.management import call_command
from django.core.management.base import CommandError
from django.http import FileResponse, Http404, HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.urls import reverse_lazy
from django.views.generic import ListView, View
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import filters, status, viewsets
from rest_framework.decorators import action
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import BasePermission
from rest_framework.request import Request
from rest_framework.response import Response

from management.backup_artifacts import backup_manifest_path
from management.forms import BackupOptionsForm
from management.models import BackupOptions, NotificationModel
from management.notifications import notify_operational_issue, resolve_operational_issue
from management.serializer.backup import BackupFileSerializer, BackupSerializer
from trustpoint.logger import LoggerMixin
from trustpoint.views.base import SortableTableFromListMixin, UserPermissionRequiredMixin
from users.permissions import AppPermissions
from util.sftp import SftpClient, SftpError


def _safe_backup_file_path(backup_dir: Path, filename: str) -> Path | None:
    """Return a backup file path only for plain filenames inside the backup directory."""
    if Path(filename).name != filename:
        return None

    path = backup_dir / filename
    if not path.is_file():
        return None
    return path


def get_backup_file_data(filename: str) -> dict[str, Any]:
    """Retrieve metadata for a single backup file.

    Args:
        filename: Name of the backup file.

    Returns:
        A dict with keys:
          - filename: str
          - created_at: str (formatted 'YYYY-MM-DD HH:MM:SS' in UTC)
          - modified_at: str (formatted 'YYYY-MM-DD HH:MM:SS' in UTC)
          - size_kb: str (size in KB to one decimal place)

        Returns an empty dict if the file does not exist or is not a regular file.
    """
    backup_dir: Path = settings.BACKUP_FILE_PATH
    file_path = _safe_backup_file_path(backup_dir, filename)
    if file_path is None:
        return {}
    stat = file_path.stat()
    created_dt = dt.datetime.fromtimestamp(stat.st_ctime, dt.UTC)
    modified_dt = dt.datetime.fromtimestamp(stat.st_mtime, dt.UTC)
    size_kb = stat.st_size / 1024
    return {
        'filename': filename,
        'created_at': created_dt.strftime('%Y-%m-%d %H:%M:%S'),
        'modified_at': modified_dt.strftime('%Y-%m-%d %H:%M:%S'),
        'size_kb': f'{size_kb:.1f}',
        'size_bytes': stat.st_size,
    }


def create_db_backup() -> str:
    """Create a compressed database backup file in the configured directory.

    The shared `trustpointbackup` command owns directory creation, locking and notifications.

    Returns:
        The filename of the created backup file.

    Raises:
        OSError: If the configured backup directory cannot be created.
        CommandError: If the backup command fails.
    """
    timestamp = dt.datetime.now(dt.UTC).strftime('%Y-%m-%d_%H-%M-%S')
    filename = f'backup_{timestamp}_{uuid4().hex}.dump.gz'
    call_command('trustpointbackup', filename=filename)
    return filename


class BackupManageView(UserPermissionRequiredMixin, SortableTableFromListMixin, LoggerMixin, ListView):  # type: ignore[type-arg,misc]
    """Display existing backups and handle backup-related actions.

    GET:
      - Renders a table of existing backup files.
      - Includes a form for editing SFTP/backup settings.

    POST:
      Depending on which button was clicked, performs one of:
        - create_local_backup: Creates a new database backup locally.
        - create_sftp_backup: Creates a new database backup and uploads via SFTP.
        - test_sftp_connection: Validates SFTP credentials without saving them.
        - save_backup_settings: Saves or updates BackupOptions.
        - reset_backup_settings: Deletes existing BackupOptions, reverting to defaults.
    """

    template_name = 'management/backups/manage_backups.html'
    permission_required = AppPermissions.MANAGE_BACKUPS
    context_object_name = 'backup_files'
    paginate_by = 20
    default_sort_param = 'filename'
    success_url = reverse_lazy('management:backups')

    def get_queryset(self) -> Any:  # list[dict[str, Any]]
        """Collect metadata for all backup_*.dump.gz files under BACKUP_FILE_PATH."""
        backup_dir: Path = settings.BACKUP_FILE_PATH
        try:
            files = [p.name for p in backup_dir.iterdir() if p.is_file()]
        except (FileNotFoundError, NotADirectoryError):
            return []
        backups = [f for f in files if f.startswith('backup_') and f.endswith('.dump.gz')]
        data: list[dict[str, Any]] = [get_backup_file_data(f) for f in backups]
        data = self._sort_list_of_dicts(data, self.request.GET.get('sort', self.default_sort_param))
        self.object_list = data
        return data

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the BackupOptions form to the template context."""
        context = super().get_context_data(**kwargs)
        instance, _ = BackupOptions.objects.get_or_create(pk=1)
        context['backup_options_form'] = BackupOptionsForm(instance=instance)
        # Check if settings have been saved (not default values)
        context['has_saved_settings'] = instance.enable_sftp_storage and bool(instance.host) and bool(instance.user)
        return context

    def post(self, request: Any, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Handle form submissions for backup or SFTP settings."""
        if not request.user.has_perm(AppPermissions.MANAGE_BACKUPS):
            raise PermissionDenied

        if 'create_local_backup' in request.POST:
            return self._handle_create_local_backup(request)

        if 'create_sftp_backup' in request.POST:
            return self._handle_create_sftp_backup(request)

        if 'test_sftp_connection' in request.POST:
            return self._handle_test_sftp(request)

        if 'save_backup_settings' in request.POST:
            return self._handle_save_settings(request)

        if 'reset_backup_settings' in request.POST:
            return self._handle_reset_settings(request)

        return redirect(self.success_url)

    @staticmethod
    def _remote_backup_path(remote_directory: str, filename: str) -> str:
        """Build the remote path for a backup artifact."""
        if remote_directory.endswith('/'):
            return f'{remote_directory}{filename}'
        if remote_directory:
            return f'{remote_directory}/{filename}'
        return filename

    def _handle_create_local_backup(self, request: Any) -> HttpResponse:
        """Create a new backup file locally only."""
        try:
            filename = create_db_backup()
            msg = f'Database backup created locally: {filename}'
            self.logger.info(msg)
            messages.success(request, msg)
        except (OSError, CommandError) as exc:
            err_msg = f'Error creating database backup: {exc}'
            self.logger.exception(err_msg)
            messages.error(request, err_msg)
        return redirect(self.success_url)

    def _handle_create_sftp_backup(self, request: Any) -> HttpResponse:
        """Create a new backup file and upload it via SFTP."""
        try:
            filename = create_db_backup()
            msg = f'Database backup created: {filename}'
            self.logger.info(msg)
            messages.success(request, msg)
        except (OSError, CommandError) as exc:
            err_msg = f'Error creating database backup: {exc}'
            self.logger.exception(err_msg)
            messages.error(request, err_msg)
            return redirect(self.success_url)

        try:
            opts = BackupOptions.objects.get(pk=1)
        except BackupOptions.DoesNotExist:
            warn_msg = 'Backup created locally; no SFTP settings found.'
            self.logger.warning(warn_msg)
            messages.warning(request, warn_msg)
            return redirect(self.success_url)

        overrides = {
            'host': opts.host,
            'host_key': opts.host_key,
            'port': opts.port,
            'user': opts.user,
            'auth_method': opts.auth_method,
            'password': opts.password or '',
            'private_key': opts.private_key or '',
            'key_passphrase': opts.key_passphrase or '',
            'remote_directory': opts.remote_directory or '',
        }

        try:
            client = SftpClient(overrides=overrides)
        except SftpError as exc:
            err_msg = f'Failed to create SFTP client: {exc}'
            self.logger.exception(err_msg)
            messages.error(request, err_msg)
            notify_operational_issue(
                'BACKUP_UPLOAD_FAILED',
                NotificationModel.NotificationMessageType.BACKUP_FAILED,
                NotificationModel.NotificationTypes.CRITICAL,
                {'stage': 'SFTP backup upload'},
            )
            return redirect(self.success_url)

        local_file = settings.BACKUP_FILE_PATH / filename
        rd = client.remote_directory or ''
        remote_path = self._remote_backup_path(rd, filename)

        try:
            client.upload_file(local_file, remote_path)
            manifest_file = backup_manifest_path(local_file)
            if manifest_file.is_file():
                client.upload_file(manifest_file, self._remote_backup_path(rd, manifest_file.name))
            msg = f'Uploaded {filename} via SFTP to {remote_path}.'
            self.logger.info(msg)
            messages.success(request, msg)
            resolve_operational_issue('BACKUP_UPLOAD_FAILED')
        except SftpError as exc:
            err_msg = f'Backup created locally; SFTP upload failed: {exc}'
            self.logger.exception(err_msg)
            messages.error(request, err_msg)
            notify_operational_issue(
                'BACKUP_UPLOAD_FAILED',
                NotificationModel.NotificationMessageType.BACKUP_FAILED,
                NotificationModel.NotificationTypes.CRITICAL,
                {'stage': 'SFTP backup upload'},
            )

        return redirect(self.success_url)

    def _handle_test_sftp(self, request: Any) -> HttpResponse:
        """Logic for testing SFTP connection without saving settings."""
        instance, _ = BackupOptions.objects.get_or_create(pk=1)
        form = BackupOptionsForm(request.POST, instance=instance)
        if form.is_valid():
            cd = form.cleaned_data
            overrides = {
                'host': cd['host'],
                'host_key': cd.get('host_key', ''),
                'port': cd['port'],
                'user': cd['user'],
                'auth_method': cd['auth_method'],
                'password': cd.get('password', ''),
                'private_key': cd.get('private_key', ''),
                'key_passphrase': cd.get('key_passphrase', ''),
                'remote_directory': cd.get('remote_directory', ''),
            }
            try:
                client = SftpClient(overrides=overrides)
                client.test_connection()
                msg = 'SFTP connection successful.'
                self.logger.info(msg)
                messages.success(request, msg)
            except SftpError as exc:
                err_msg = f'SFTP connection failed: {exc}'
                self.logger.exception(err_msg)
                messages.error(request, err_msg)
        else:
            self.logger.warning('SFTP test form invalid.')
            for field, errors in form.errors.items():
                for error in errors:
                    self.logger.warning('Form error: %s: %s', field, error)

        self.object_list = self.get_queryset()
        context = self.get_context_data()
        context['backup_options_form'] = form
        return self.render_to_response(context)

    def _handle_save_settings(self, request: Any) -> HttpResponse:
        """Logic for saving or updating backup/SFTP settings."""
        instance, _ = BackupOptions.objects.get_or_create(pk=1)
        form = BackupOptionsForm(request.POST, instance=instance)
        if form.is_valid():
            form.save()
            msg = 'Backup settings saved successfully.'
            self.logger.info(msg)
            messages.success(request, msg)
            return redirect(self.success_url)

        error_messages: list[str] = []
        for field, errors in form.errors.items():
            if field == '__all__':
                error_messages.extend(str(error) for error in errors)
            else:
                error_messages.extend([f'{field.capitalize()}: {error}' for error in errors])

        for err_msg in error_messages:
            self.logger.warning('Backup settings form error: %s', err_msg)
            messages.error(request, err_msg)

        self.object_list = self.get_queryset()
        context = self.get_context_data()
        context['backup_options_form'] = form
        return self.render_to_response(context)

    def _handle_reset_settings(self, request: Any) -> HttpResponse:
        """Logic for resetting (deleting) backup/SFTP settings."""
        BackupOptions.objects.filter(pk=1).delete()
        msg = 'Backup settings have been reset.'
        self.logger.warning(msg)
        messages.warning(request, msg)
        # After reset, redirect to refresh the page with new default instance
        return redirect(self.success_url)


class BackupFileDownloadView(UserPermissionRequiredMixin, View):
    """Serve a backup file, bundled with its manifest when available."""

    permission_required = AppPermissions.MANAGE_BACKUPS

    def get(self, _request: Any, filename: str) -> FileResponse:
        """Return the requested backup file as an attachment."""
        return backup_file_response(filename)


def backup_file_response(filename: str) -> FileResponse:
    """Serve one backup file, bundled with its manifest sidecar when the manifest exists.

    Args:
        filename: Name of the backup file to download.

    Returns:
        A FileResponse streaming the file or a ZIP bundle containing the dump and its manifest.

    Raises:
        Http404: If the requested file does not exist.
    """
    backup_dir: Path = settings.BACKUP_FILE_PATH
    file_path = _safe_backup_file_path(backup_dir, filename)
    if file_path is None:
        msg = f'Backup file not found: {filename}'
        raise Http404(msg)

    manifest_path = backup_manifest_path(file_path)
    if manifest_path.is_file():
        with ExitStack() as stack:
            output = stack.enter_context(TemporaryFile())
            _build_zip_backup_artifact(filename, file_path, manifest_path, output)
            output.seek(0)
            response = FileResponse(
                output,
                as_attachment=True,
                filename=_bundle_filename(filename),
                content_type='application/zip',
            )
            stack.pop_all()  # FileResponse owns the open file until the response closes.
            return response

    return FileResponse(
        file_path.open('rb'),
        as_attachment=True,
        filename=filename,
        content_type='application/octet-stream',
    )


def _bundle_filename(filename: str) -> str:
    """Return a download filename for a backup bundle."""
    if filename.endswith('.dump.gz'):
        return f'{filename.removesuffix(".dump.gz")}.zip'
    return f'{filename}.zip'


def _backup_artifact_filename(filename: str, archive_format: str) -> str:
    """Return the nested artifact filename for a selected backup payload."""
    if filename.endswith('.dump.gz'):
        base_name = filename.removesuffix('.dump.gz')
    elif filename.endswith('.dump'):
        base_name = filename.removesuffix('.dump')
    else:
        base_name = Path(filename).stem
    return f'{base_name}.{archive_format}'


def _backup_payload_paths(backup_dir: Path, filename: str) -> tuple[Path, Path | None] | None:
    """Return the selected backup payload path and optional manifest sidecar."""
    path = _safe_backup_file_path(backup_dir, filename)
    if path is None:
        return None

    manifest_path = backup_manifest_path(path)
    return path, manifest_path if manifest_path.is_file() else None


def _build_zip_backup_artifact(filename: str, path: Path, manifest_path: Path | None, output: BinaryIO) -> None:
    """Write one self-contained ZIP artifact to the supplied file."""
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as zip_archive:
        zip_archive.write(path, arcname=filename)
        if manifest_path is not None:
            zip_archive.write(manifest_path, arcname=manifest_path.name)


def _build_tar_gz_backup_artifact(filename: str, path: Path, manifest_path: Path | None, output: BinaryIO) -> None:
    """Write one self-contained tar.gz artifact to the supplied file."""
    with tarfile.open(fileobj=output, mode='w:gz') as tar_archive:
        tar_archive.add(path, arcname=filename)
        if manifest_path is not None:
            tar_archive.add(manifest_path, arcname=manifest_path.name)


class BackupFilesDownloadMultipleView(UserPermissionRequiredMixin, View):
    """Download multiple selected backup files as a ZIP or tar.gz archive."""

    permission_required = AppPermissions.MANAGE_BACKUPS

    def post(self, request: Any, archive_format: str) -> FileResponse | HttpResponse:
        """Bundle selected backups into an archive.

        Args:
            request: The HTTP request, containing POST data 'selected' (a list of filenames).
            archive_format: Either 'zip' or 'tar.gz'.

        Returns:
            A FileResponse streaming the archive, or a redirect for an empty selection.

        Raises:
            Redirect to management:backups with an error if no valid files are selected.
        """
        filenames: list[str] = request.POST.getlist('selected')
        if not filenames:
            messages.error(request, 'No files selected for download.')
            return redirect('management:backups')

        backup_dir: Path = settings.BACKUP_FILE_PATH
        ext = archive_format.lower()
        with ExitStack() as stack:
            output = stack.enter_context(TemporaryFile())
            has_files = False
            with zipfile.ZipFile(output, 'w') if ext == 'zip' else tarfile.open(fileobj=output, mode='w:gz') as archive:
                for filename in filenames:
                    payload_paths = _backup_payload_paths(backup_dir, filename)
                    if payload_paths is None:
                        continue
                    path, manifest_path = payload_paths
                    with TemporaryFile() as artifact:
                        artifact_name = _backup_artifact_filename(filename, 'zip' if ext == 'zip' else 'tar.gz')
                        if isinstance(archive, zipfile.ZipFile):
                            _build_zip_backup_artifact(filename, path, manifest_path, artifact)
                            artifact.seek(0)
                            with archive.open(artifact_name, 'w', force_zip64=True) as member:
                                copyfileobj(artifact, member)
                        else:
                            _build_tar_gz_backup_artifact(filename, path, manifest_path, artifact)
                            info = tarfile.TarInfo(artifact_name)
                            info.size = artifact.tell()
                            artifact.seek(0)
                            archive.addfile(info, artifact)
                    has_files = True

            if not has_files:
                messages.error(request, 'No valid files to download.')
                return redirect('management:backups')

            output.seek(0)
            response = FileResponse(
                output,
                as_attachment=True,
                filename=f'backups.{ext}',
                content_type='application/octet-stream',
            )
            stack.pop_all()  # FileResponse owns the open file until the response closes.
            return response


class BackupFilesDeleteMultipleView(UserPermissionRequiredMixin, View, LoggerMixin):
    """Delete multiple selected backup files and notify the user."""

    permission_required = AppPermissions.MANAGE_BACKUPS

    def post(self, request: Any) -> HttpResponse:
        """Delete the selected backup files.

        Args:
            request: The HTTP request, containing POST data 'selected' (list of filenames).

        Returns:
            An HttpResponse redirecting back to the backups page.
        """
        filenames: list[str] = request.POST.getlist('selected')
        if not filenames:
            msg = 'No files selected for deletion.'
            self.logger.warning(msg)
            messages.error(request, msg)
            return redirect('management:backups')

        backup_dir: Path = settings.BACKUP_FILE_PATH
        deleted: list[str] = []
        errors: list[str] = []

        for fname in filenames:
            path = _safe_backup_file_path(backup_dir, fname)
            if path is None:
                warn_msg = f'File not found for deletion: {fname}'
                self.logger.warning(warn_msg)
                errors.append(fname)
                continue
            try:
                path.unlink()
                manifest_path = backup_manifest_path(path)
                if manifest_path.is_file():
                    manifest_path.unlink()
                info = f'Deleted backup file: {fname}'
                self.logger.info(info)
                deleted.append(fname)
            except OSError as exc:
                err_msg = f'Error deleting backup file {fname}: {exc}'
                self.logger.exception(err_msg)
                errors.append(fname)

        if deleted:
            messages.success(request, f'Deleted: {", ".join(deleted)}')
        if errors:
            messages.error(request, f'Errors deleting: {", ".join(errors)}')

        return redirect('management:backups')


class CanManageBackup(BasePermission):
    """Allow only users permitted to manage backup settings."""

    def has_permission(self, request: HttpRequest, _view: Any) -> bool:
        """Check if the user has permission to manage backup settings."""
        return bool(
            request.user and request.user.is_authenticated and request.user.has_perm(AppPermissions.MANAGE_BACKUPS)
        )


@extend_schema(tags=['Backup'])
@extend_schema_view(
    list=extend_schema(description='Retrieve a list of all backup settings.'),
    retrieve=extend_schema(description='Retrieve backup settings by id.'),
)
class BackupViewSet(viewsets.ReadOnlyModelViewSet[Any]):
    """Read-only view of Backup instances.

    Backup settings are written through the management UI, which owns every
    field; this endpoint only exposes the non-secret view.
    """

    queryset = BackupOptions.objects.all().order_by('-user')
    serializer_class = BackupSerializer
    permission_classes: ClassVar = [CanManageBackup]  # type: ignore[misc]
    filter_backends: ClassVar = [  # type: ignore[misc]
        DjangoFilterBackend,
        filters.SearchFilter,
        filters.OrderingFilter,
    ]
    filterset_fields: ClassVar = ['user']
    search_fields: ClassVar = ['user']
    ordering_fields: ClassVar = ['user']


@extend_schema(tags=['Backup'])
class BackupFileViewSet(LoggerMixin, viewsets.GenericViewSet[Any]):
    """Create, list and download database backup artifacts.

    Backup creation runs the same command as the management page and blocks until the dump is written; a large
    database keeps the request open for as long as the dump takes.
    """

    permission_classes: ClassVar = [CanManageBackup]  # type: ignore[misc]
    pagination_class: ClassVar = PageNumberPagination  # type: ignore[misc]
    lookup_url_kwarg = 'filename'
    lookup_value_regex = '[^/]+'
    # Files, not rows: the empty queryset only satisfies schema introspection.
    queryset = BackupOptions.objects.none()

    @staticmethod
    def _entries() -> list[dict[str, Any]]:
        """Return metadata for every backup file, newest first."""
        backup_dir: Path = settings.BACKUP_FILE_PATH
        try:
            files = [p.name for p in backup_dir.iterdir() if p.is_file()]
        except (FileNotFoundError, NotADirectoryError):
            return []
        backups = [name for name in files if name.startswith('backup_') and name.endswith('.dump.gz')]
        entries = [get_backup_file_data(name) for name in backups]
        return [entry for entry in entries if entry]

    @extend_schema(responses={200: BackupFileSerializer(many=True)}, description='List the backup files on disk.')
    def list(self, _request: Request) -> Response:
        """List backup files, newest first."""
        entries = sorted(self._entries(), key=lambda entry: entry['created_at'], reverse=True)
        page = self.paginate_queryset(entries)
        if page is None:
            return Response(BackupFileSerializer(entries, many=True).data)
        return self.get_paginated_response(BackupFileSerializer(page, many=True).data)

    @extend_schema(responses={200: BackupFileSerializer, 404: None}, description="Return one backup file's metadata.")
    def retrieve(self, _request: Request, filename: str | None = None) -> Response:
        """Return the metadata of one backup file."""
        entry = get_backup_file_data(filename or '')
        if not entry:
            msg = f'Backup file not found: {filename}'
            raise Http404(msg)
        return Response(BackupFileSerializer(entry).data)

    @extend_schema(
        request=None,
        responses={201: BackupFileSerializer, 500: None},
        description=(
            'Create a database backup with the same command the management page uses. The request blocks until '
            "the dump is written and returns the new file's metadata."
        ),
    )
    def create(self, _request: Request) -> Response:
        """Create a backup and return its metadata."""
        try:
            filename = create_db_backup()
        except (OSError, CommandError):
            self.logger.exception('Database backup creation failed.')
            return Response(
                {'detail': 'Backup failed. Check the server log for details.'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        entry = get_backup_file_data(filename)
        if not entry:
            return Response(
                {'detail': 'The backup command finished without writing a file.'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        return Response(BackupFileSerializer(entry).data, status=status.HTTP_201_CREATED)

    @extend_schema(
        responses={(200, 'application/octet-stream'): OpenApiTypes.BINARY, 404: None},
        description=(
            'Download one backup file. When the manifest sidecar exists the response is a ZIP bundle with the '
            'dump and its manifest, otherwise the raw file is streamed.'
        ),
    )
    @action(detail=True, methods=['get'], url_path='download')
    def download(self, _request: Request, filename: str | None = None) -> FileResponse:
        """Stream one backup file, bundled with its manifest when present."""
        return backup_file_response(filename or '')
