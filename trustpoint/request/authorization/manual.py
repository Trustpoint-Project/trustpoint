# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Provides the 'ManualAuthorization' class using the Composite pattern for modular manual authorization."""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

from request.security_hardening import require_single_security_config

from .base import (
    CertificateProfileAuthorization,
    CompositeAuthorization,
    DomainScopeValidation,
    ProtocolAuthorization,
    SecurityConfigAuthorization,
)

if TYPE_CHECKING:
    from request.request_context import BaseCertificateRequestContext, BaseRequestContext


class ManualAuthorization(CompositeAuthorization):
    """Composite authorization handler for manual requests."""

    def __init__(self) -> None:
        """Initialize the composite authorization handler with the default set of components."""
        super().__init__()

        self.add(DomainScopeValidation())
        self.add(CertificateProfileAuthorization())
        self.add(ProtocolAuthorization(['manual']))
        self.add(SecurityConfigAuthorization())

    def authorize(self, context: BaseRequestContext) -> None:
        """Refuse manual issuance when policy configuration is missing or ambiguous."""
        require_single_security_config(cast('BaseCertificateRequestContext', context))
        super().authorize(context)
