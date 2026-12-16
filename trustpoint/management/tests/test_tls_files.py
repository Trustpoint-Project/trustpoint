# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for writing TLS material to the runtime paths."""

from pathlib import Path
from unittest.mock import Mock

from management.tls_files import write_tls_pem_files

KEY_MODE = 0o600


def test_write_tls_pem_files_sets_restrictive_key_mode(tmp_path: Path) -> None:
    """The TLS private key must not inherit the process umask."""
    credential = Mock()
    credential.get_private_key_serializer.return_value.as_pkcs8_pem.return_value = b'key'
    credential.get_certificate_serializer.return_value.as_pem.return_value = b'certificate'
    credential.get_certificate_chain_serializer.return_value.as_pem.return_value = b''
    key_path = tmp_path / 'key.pem'
    cert_path = tmp_path / 'cert.pem'
    chain_path = tmp_path / 'chain.pem'

    write_tls_pem_files(credential, key_path=key_path, cert_path=cert_path, chain_path=chain_path)

    assert key_path.stat().st_mode & 0o777 == KEY_MODE
    assert not chain_path.exists()
