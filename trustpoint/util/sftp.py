# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

# util/sftp.py
"""Wrapper around Paramiko SFTP functionality and related exceptions."""

import io
import re
import time
from contextlib import ExitStack, suppress
from pathlib import Path, PurePosixPath
from typing import Any
from uuid import uuid4

import paramiko
from django.core.exceptions import ValidationError

from management.models import BackupOptions
from util.ssh import parse_ssh_host_key

SSH_DEFAULT_PORT = 22
SFTP_CONNECT_TIMEOUT_SECONDS = 10
SFTP_OPERATION_TIMEOUT_SECONDS = 60
BACKUP_FILENAME_PATTERN = re.compile(r'^backup_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}_[0-9a-f]{32}\.dump\.gz$')


class SftpError(Exception):
    """Custom exception for any SFTP-related failures."""


def _remote_backup_layout(remote_directory: str) -> tuple[str, str]:
    """Return the directory to list and the path prefix for remote backup files."""
    if not remote_directory:
        return '.', ''
    return remote_directory.rstrip('/') or '/', f'{remote_directory.rstrip("/")}/'


def _remote_backup_entries(entries: list[Any]) -> tuple[list[tuple[float, str]], list[tuple[float, str]]]:
    """Split remote directory entries into Trustpoint backup payloads and manifests."""
    backups: list[tuple[float, str]] = []
    manifests: list[tuple[float, str]] = []
    for entry in entries:
        modified_at = float(entry.st_mtime or 0)
        if BACKUP_FILENAME_PATTERN.match(entry.filename):
            backups.append((modified_at, entry.filename))
        elif entry.filename.endswith('.dump.gz.manifest.json') and BACKUP_FILENAME_PATTERN.match(
            entry.filename.removesuffix('.manifest.json')
        ):
            manifests.append((modified_at, entry.filename))
    return backups, manifests


class SftpClient:
    """Wrapper around Paramiko SFTP functionality.

    If instantiated without overrides, reads settings from BackupOptions(pk=1).
    Optionally, an overrides dict can supply:
      host, host_key, port, user, auth_method, password, private_key, key_passphrase,
      local_storage, remote_directory.
    """

    def __init__(self, overrides: dict[str, Any] | None = None) -> None:
        """Initialize the SftpClient.

        Args:
            overrides: If provided, a dict of any BackupOptions fields to override.
        """
        try:
            opts = BackupOptions.objects.get(pk=1)
        except BackupOptions.DoesNotExist:
            opts = None

        def _get(field: str, default: Any = None) -> Any:
            if overrides and field in overrides:
                return overrides[field]
            if opts:
                return getattr(opts, field)
            return default

        self.host: str = _get('host', '') or ''
        self.host_key: str = _get('host_key', '') or ''
        self.port: int = _get('port', default=2222) or 2222
        self.username: str = _get('user', '') or ''
        self.auth_method: str = _get('auth_method', '') or ''
        self.password: str | None = _get('password', '') or None
        self.private_key_text: str | None = _get('private_key', '') or None
        self.passphrase: str | None = _get('key_passphrase', '') or None

        self.remote_directory: str = (_get('remote_directory', '') or '').strip()

        if self.auth_method:
            valid_methods = BackupOptions.AuthMethod.values
            if self.auth_method not in valid_methods:
                msg = f'Invalid auth_method: {self.auth_method}'
                raise SftpError(msg)
            if self.auth_method == BackupOptions.AuthMethod.PASSWORD and not self.password:
                msg = 'Password is required for password authentication.'
                raise SftpError(msg)
            if self.auth_method == BackupOptions.AuthMethod.SSH_KEY and not (self.private_key_text or '').strip():
                msg = 'Private key is required for SSH-key authentication.'
                raise SftpError(msg)

    def _load_private_key(self) -> paramiko.PKey:
        """Load a Paramiko PKey from the stored private_key_text and passphrase.

        Returns:
            A Paramiko PKey object.

        Raises:
            SftpError: If key loading fails or no key provided.
        """
        if not self.private_key_text:
            msg = 'No private key provided.'
            raise SftpError(msg)

        key_stream = io.StringIO(self.private_key_text)
        last_error: paramiko.SSHException | None = None
        for key_type in (paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey):
            key_stream.seek(0)
            try:
                return key_type.from_private_key(key_stream, password=self.passphrase or None)
            except paramiko.SSHException as exc:
                last_error = exc
        msg = f'Failed to load private key: {last_error}'
        raise SftpError(msg) from last_error

    def _connect_sftp(self) -> tuple[paramiko.SSHClient, paramiko.SFTPClient]:
        """Verify the pinned server key, then authenticate and open SFTP.

        Returns:
            A tuple of (SSHClient, SFTPClient), both owned by the caller.

        Raises:
            SftpError: If no auth_method is set or authentication/SSH errors occur.
        """
        if not self.auth_method:
            msg = 'No SFTP configured; cannot connect.'
            raise SftpError(msg)

        if not self.host_key.strip():
            msg = 'A trusted SFTP server host public key is required.'
            raise SftpError(msg)
        try:
            server_key = parse_ssh_host_key(self.host_key)
        except ValidationError as exc:
            msg = 'Invalid SFTP server host public key.'
            raise SftpError(msg) from exc

        pkey = self._load_private_key() if self.auth_method == BackupOptions.AuthMethod.SSH_KEY else None
        try:
            with ExitStack() as stack:
                ssh = stack.enter_context(paramiko.SSHClient())
                host_name = self.host if self.port == SSH_DEFAULT_PORT else f'[{self.host}]:{self.port}'
                ssh.get_host_keys().add(host_name, server_key.get_name(), server_key)
                ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
                ssh.connect(
                    hostname=self.host,
                    port=self.port,
                    username=self.username,
                    password=self.password if self.auth_method == BackupOptions.AuthMethod.PASSWORD else None,
                    pkey=pkey,
                    allow_agent=False,
                    look_for_keys=False,
                    timeout=SFTP_CONNECT_TIMEOUT_SECONDS,
                    banner_timeout=SFTP_CONNECT_TIMEOUT_SECONDS,
                    auth_timeout=SFTP_CONNECT_TIMEOUT_SECONDS,
                )
                sftp = ssh.open_sftp()
                if sftp is None:
                    msg = 'Authentication failed.'
                    raise SftpError(msg)
                channel = sftp.get_channel()
                if channel is not None:
                    channel.settimeout(SFTP_OPERATION_TIMEOUT_SECONDS)
                stack.pop_all()  # The caller closes the connected SSH client.
                return ssh, sftp

        except paramiko.AuthenticationException as e:
            msg = 'Authentication failed.'
            raise SftpError(msg) from e
        except (paramiko.SSHException, paramiko.hostkeys.InvalidHostKey, UnicodeError) as e:
            msg = f'SSH error: {e}'
            raise SftpError(msg) from e
        except OSError as e:
            msg = f'Could not connect to {self.host}:{self.port} - {e}'
            raise SftpError(msg) from e

    def test_connection(self) -> None:
        """Attempt an SFTP connection with the current settings.

        Raises:
            SftpError: If no auth_method, authentication fails, or any SSH error.
        """
        ssh: paramiko.SSHClient | None = None
        try:
            ssh, sftp = self._connect_sftp()
            sftp.close()
        finally:
            if ssh is not None:
                ssh.close()

    def upload_file(self, local_filepath: Path, remote_path: str) -> None:  # noqa: C901
        """Upload a single local file to the remote_path via SFTP.

        Args:
            local_filepath: Path to the local file to upload.
            remote_path: Full remote path (including filename) at the server.

        Raises:
            SftpError: If no auth_method, local file missing, or any SSH/SFTP error.
        """
        if not self.auth_method:
            msg = 'No SFTP configured; cannot upload.'
            raise SftpError(msg)

        if not local_filepath.exists() or not local_filepath.is_file():
            msg = f'Local file does not exist: {local_filepath}'
            raise SftpError(msg)

        ssh: paramiko.SSHClient | None = None
        try:
            ssh, sftp = self._connect_sftp()

            # Ensure remote directory exists (mkdir -p behavior)
            remote_dir = PurePosixPath(remote_path).parent
            if str(remote_dir) not in ('', '.'):
                path_accum = PurePosixPath(remote_dir.anchor)
                for part in remote_dir.parts:
                    if part == remote_dir.anchor:
                        continue
                    path_accum /= part
                    try:
                        sftp.stat(str(path_accum))
                    except OSError:
                        try:
                            sftp.mkdir(str(path_accum))
                        except paramiko.SSHException as e:
                            msg = f'Failed to create remote directory {path_accum}: {e}'
                            raise SftpError(msg) from e
                        except PermissionError as e:
                            msg = f'Failed to create remote directory {path_accum}: {e}'
                            raise SftpError(msg) from e

            staged_path = str(PurePosixPath(remote_path).with_name(f'.pending-{uuid4().hex}'))
            try:
                sftp.put(str(local_filepath), staged_path)
                sftp.rename(staged_path, remote_path)
            finally:
                with suppress(OSError, paramiko.SSHException):
                    sftp.remove(staged_path)

            sftp.close()
        except (paramiko.SSHException, OSError) as e:
            msg = f'Upload failed: {e}'
            raise SftpError(msg) from e
        finally:
            if ssh is not None:
                ssh.close()

    def prune_backups(self, *, keep_days: int, keep_filename: str | None = None) -> list[str]:
        """Delete remote backup payloads older than the retention window, always keeping the newest."""
        if keep_days <= 0:
            return []
        ssh: paramiko.SSHClient | None = None
        try:
            ssh, sftp = self._connect_sftp()
            listing, prefix = _remote_backup_layout(self.remote_directory)
            backups, manifests = _remote_backup_entries(sftp.listdir_attr(listing))
            newest = max(backups, key=lambda item: (item[0], item[1]))[1] if backups else None
            cutoff = time.time() - keep_days * 86400
            removed: list[str] = []
            expired_names: set[str] = set()
            for modified_at, name in backups:
                if name in {keep_filename, newest} or modified_at >= cutoff:
                    continue
                expired_names.add(name)
                sftp.remove(f'{prefix}{name}')
                with suppress(OSError, paramiko.SSHException):
                    sftp.remove(f'{prefix}{name}.manifest.json')
                removed.append(name)
            payload_names = {name for _, name in backups}
            for modified_at, name in manifests:
                payload_name = name.removesuffix('.manifest.json')
                if modified_at < cutoff and (payload_name not in payload_names or payload_name in expired_names):
                    with suppress(OSError, paramiko.SSHException):
                        sftp.remove(f'{prefix}{name}')
            sftp.close()
        except (paramiko.SSHException, OSError) as e:
            msg = f'Remote prune failed: {e}'
            raise SftpError(msg) from e
        else:
            return removed
        finally:
            if ssh is not None:
                ssh.close()
