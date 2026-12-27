# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""REST enrollment identity: an application credential must not authorize enrollment."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography import x509

from devices.models import DeviceModel
from pki.models.cert_profile import CertificateProfileModel
from pki.models.issued_credential import IssuedCredentialModel
from pki.tests.credential_helpers import issue_test_credential
from request.authentication.rest import RestAuthentication, RestReenrollmentAuthentication
from request.authorization.rest import RestReenrollmentProfileAuthorization
from request.request_context import RestCertificateRequestContext


def _application_credential(device: DeviceModel) -> tuple[IssuedCredentialModel, x509.Certificate]:
    issued = issue_test_credential(device, 'tls_client', common_name='Application credential')
    return issued, issued.credential.certificate.get_certificate_serializer().as_crypto()


@pytest.mark.django_db
def test_application_credential_does_not_authenticate_initial_enrollment(
    device_instance_onboarding: dict[str, Any],
) -> None:
    """An app certificate must not be accepted as the identity for initial enrollment."""
    device = device_instance_onboarding['device']
    _issued, certificate = _application_credential(device)
    context = RestCertificateRequestContext(operation='enroll', protocol='rest')
    context.client_certificate = certificate

    RestReenrollmentAuthentication().authenticate(context)

    assert context.device is None


@pytest.mark.django_db
def test_reenrollment_rejects_a_password_without_a_client_certificate(
    est_device_without_onboarding: dict[str, Any],
) -> None:
    """A device password must not replace the existing credential certificate for re-enrollment."""
    device = est_device_without_onboarding['device']
    context = RestCertificateRequestContext(operation='reenroll', protocol='rest')
    context.rest_username = device.common_name
    context.rest_password = device.no_onboarding_config.est_password

    with pytest.raises(ValueError, match='Client certificate is required for reenrollment'):
        RestAuthentication().authenticate(context)

    assert context.device is None


@pytest.mark.django_db
def test_reenrollment_does_not_fall_back_when_the_certificate_is_invalid(
    est_device_without_onboarding: dict[str, Any],
) -> None:
    """A failed certificate check must not continue to password authentication."""
    device = est_device_without_onboarding['device']
    context = RestCertificateRequestContext(operation='reenroll', protocol='rest')
    issued, certificate = _application_credential(device)
    issued.delete()
    context.rest_username = device.common_name
    context.rest_password = device.no_onboarding_config.est_password
    context.client_certificate = certificate
    context.cert_requested = object()  # type: ignore[assignment]  # Credential lookup fails before CSR checks.

    with pytest.raises(ValueError, match='Issued credential not found'):
        RestAuthentication().authenticate(context)

    assert context.device is None


@pytest.mark.django_db
def test_reenrollment_rejects_a_profile_other_than_the_credential_profile(
    device_instance_onboarding: dict[str, Any],
    cert_profile_instance: None,
) -> None:
    """Reenrollment may not switch to the domain-credential profile."""
    device = device_instance_onboarding['device']
    _issued, certificate = _application_credential(device)
    context = RestCertificateRequestContext(operation='reenroll', protocol='rest')
    context.device = device
    context.client_certificate = certificate
    context.certificate_profile_model = CertificateProfileModel.objects.get(unique_name='domain_credential')

    with pytest.raises(ValueError, match='existing credential certificate profile'):
        RestReenrollmentProfileAuthorization().authorize(context)

    assert context.http_response_status == 403


@pytest.mark.django_db
def test_reenrollment_accepts_the_credential_profile(device_instance_onboarding: dict[str, Any]) -> None:
    """Reenrollment with the credential's own profile still passes."""
    device = device_instance_onboarding['device']
    issued, certificate = _application_credential(device)
    context = RestCertificateRequestContext(operation='reenroll', protocol='rest')
    context.device = device
    context.client_certificate = certificate
    context.certificate_profile_model = issued.certificate_profile

    RestReenrollmentProfileAuthorization().authorize(context)

    assert context.http_response_status is None
