# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Provides the 'RestAuthorization' class using the Composite pattern for modular REST authorization."""

from pki.models import get_credential_for_certificate
from request.request_context import BaseRequestContext, RestBaseRequestContext, RestCertificateRequestContext

from .base import (
    AuthorizationComponent,
    CertificateProfileAuthorization,
    CompositeAuthorization,
    DomainScopeValidation,
    OnboardingDomainCredentialAuthorization,
    ProtocolAuthorization,
    SecurityConfigAuthorization,
)
from .http import DeviceHttpProtocolAuthorization, HttpOperationAuthorization


class RestOperationAuthorization(HttpOperationAuthorization):
    """Authorize the requested operation for RestBaseRequestContext."""

    context_type = RestBaseRequestContext
    context_error_message = 'RestOperationAuthorization requires a RestBaseRequestContext.'


class RestReenrollmentProfileAuthorization(AuthorizationComponent):
    """Keep client-certificate re-enrollment bound to the authenticated profile."""

    def authorize(self, context: BaseRequestContext) -> None:
        """Reject a reenrollment that asks for a profile other than the credential's."""
        if not isinstance(context, RestCertificateRequestContext) or context.operation != 'reenroll':
            return
        certificate = context.client_certificate
        if certificate is None:
            return
        issued = get_credential_for_certificate(certificate)
        if context.certificate_profile_model != issued.certificate_profile:
            message = 'Reenrollment must use the existing credential certificate profile.'
            context.error(message, http_status=403)
            raise ValueError(message)


class RestAuthorization(CompositeAuthorization):
    """Composite authorization handler for REST requests."""

    def __init__(self, allowed_operations: list[str] | None = None) -> None:
        """Initialize the composite authorization handler with the default set of components.

        Args:
            allowed_operations: List of allowed REST operations. Defaults to ['enroll', 'reenroll'].
        """
        super().__init__()

        if allowed_operations is None:
            allowed_operations = ['enroll', 'reenroll']

        self.add(DomainScopeValidation())
        self.add(CertificateProfileAuthorization())
        self.add(RestReenrollmentProfileAuthorization())
        self.add(OnboardingDomainCredentialAuthorization())
        self.add(ProtocolAuthorization(['rest']))
        self.add(DeviceHttpProtocolAuthorization())
        self.add(RestOperationAuthorization(allowed_operations))
        self.add(SecurityConfigAuthorization())
