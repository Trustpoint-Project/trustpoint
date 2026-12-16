# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Validation tests for the software crypto provider configuration."""

from __future__ import annotations

import pytest
from django.core.exceptions import ValidationError
from django.test import override_settings

from crypto.models import (
    BackendKind,
    CryptoProviderProfileModel,
    CryptoProviderSoftwareConfigModel,
    SoftwareKeyEncryptionSource,
)


def _profile() -> CryptoProviderProfileModel:
    return CryptoProviderProfileModel.objects.create(
        name='software',
        backend_kind=BackendKind.SOFTWARE,
        active=True,
    )


@pytest.mark.django_db
@override_settings(DOCKER_CONTAINER=True)
def test_installed_instance_rejects_the_development_plaintext_secret() -> None:
    """An installed instance must not encrypt CA keys with the published constant."""
    config = CryptoProviderSoftwareConfigModel(
        profile=_profile(),
        encryption_source=SoftwareKeyEncryptionSource.DEV_PLAINTEXT,
    )

    with pytest.raises(ValidationError):
        config.full_clean()


@pytest.mark.django_db
@override_settings(DOCKER_CONTAINER=True)
def test_installed_instance_accepts_a_provisioned_file_secret() -> None:
    """The provisioned file secret is the supported configuration."""
    config = CryptoProviderSoftwareConfigModel(
        profile=_profile(),
        encryption_source=SoftwareKeyEncryptionSource.FILE,
        encryption_source_ref='/run/secrets/trustpoint_software_kek',
    )

    config.full_clean()
