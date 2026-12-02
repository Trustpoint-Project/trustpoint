# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for completed-runtime app-secret backend selection."""

from types import SimpleNamespace

import pytest

from appsecrets.models import AppSecretBackendKind, AppSecretBackendModel
from crypto.models import BackendKind
from setup_wizard.startup_strategies import CompletedRuntimeStartupStrategy


def _context(backend_kind: BackendKind) -> SimpleNamespace:
    return SimpleNamespace(backend_kind=backend_kind, appsecrets_configured=True)


def _appsecret(kind: AppSecretBackendKind) -> AppSecretBackendModel:
    return AppSecretBackendModel(backend_kind=kind)


def test_pkcs11_crypto_allows_software_app_secrets() -> None:
    CompletedRuntimeStartupStrategy._validate_appsecret_backend_selection(
        _context(BackendKind.PKCS11),
        _appsecret(AppSecretBackendKind.SOFTWARE),
    )


def test_software_crypto_allows_software_app_secrets() -> None:
    CompletedRuntimeStartupStrategy._validate_appsecret_backend_selection(
        _context(BackendKind.SOFTWARE),
        _appsecret(AppSecretBackendKind.SOFTWARE),
    )


def test_rest_crypto_rejects_software_app_secrets() -> None:
    with pytest.raises(RuntimeError, match='disagree'):
        CompletedRuntimeStartupStrategy._validate_appsecret_backend_selection(
            _context(BackendKind.REST),
            _appsecret(AppSecretBackendKind.SOFTWARE),
        )


def test_pkcs11_app_secrets_require_pkcs11_crypto() -> None:
    with pytest.raises(RuntimeError, match='disagree'):
        CompletedRuntimeStartupStrategy._validate_appsecret_backend_selection(
            _context(BackendKind.SOFTWARE),
            _appsecret(AppSecretBackendKind.PKCS11),
        )
