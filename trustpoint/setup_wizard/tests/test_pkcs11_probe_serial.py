# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for staged PKCS#11 probe serial handling."""

from types import SimpleNamespace

import pytest
from django.core.exceptions import ValidationError as DjangoValidationError

from crypto.adapters.pkcs11.config import Pkcs11ProviderProfile, Pkcs11TokenSelector
from crypto.domain.errors import ProviderConfigurationError
from setup_wizard.pkcs11_probe import persist_pkcs11_probe_capabilities


class _Config:
    def __init__(self) -> None:
        self.fresh_install_pkcs11_token_label = ''
        self.fresh_install_pkcs11_token_serial = ''
        self.fresh_install_pkcs11_slot_id = None
        self.update_fields: list[str] | None = None

    def save(self, *, update_fields: list[str]) -> None:
        self.update_fields = update_fields


def _profile(*, require_serial: bool) -> Pkcs11ProviderProfile:
    return Pkcs11ProviderProfile(
        name='probe',
        module_path='/usr/lib/libpkcs11-proxy.so',
        token=Pkcs11TokenSelector(token_label='Token'),
        user_pin_file='/tmp/pin',
        require_serial=require_serial,
    )


def test_probe_profile_can_resolve_without_serial() -> None:
    profile = _profile(require_serial=False)
    assert profile.token.token_serial is None


def test_operational_profile_still_requires_serial() -> None:
    with pytest.raises(ProviderConfigurationError, match='token_serial'):
        _profile(require_serial=True)


def test_empty_serial_is_rejected_before_persisting() -> None:
    config = _Config()
    capabilities = SimpleNamespace(token=SimpleNamespace(label='Token', serial='', slot_id=0))

    with pytest.raises(DjangoValidationError, match='did not report a serial'):
        persist_pkcs11_probe_capabilities(config, capabilities, [])

    assert config.fresh_install_pkcs11_token_serial == ''
    assert config.update_fields is None


def test_discovered_serial_is_persisted() -> None:
    config = _Config()
    capabilities = SimpleNamespace(token=SimpleNamespace(label='Token', serial='0000', slot_id=0))

    persist_pkcs11_probe_capabilities(config, capabilities, [])

    assert config.fresh_install_pkcs11_token_serial == '0000'
    assert config.update_fields is not None
    assert 'fresh_install_pkcs11_token_serial' in config.update_fields
