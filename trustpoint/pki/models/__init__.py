# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Package that contains all models of the PKI App."""

# ruff: noqa: I001, F401  # ignore import order as the order must be preserved to avoid circular imports

from .extension import (
    AttributeTypeAndValue,
    BasicConstraintsExtension,
    CertificateExtension,
    GeneralNameDirectoryName,
    GeneralNameDNSName,
    GeneralNameIpAddress,
    GeneralNameOtherName,
    GeneralNameRegisteredId,
    GeneralNameRFC822Name,
    GeneralNameUniformResourceIdentifier,
    IssuerAlternativeNameExtension,
    KeyUsageExtension,
    SubjectAlternativeNameExtension,
)
from .certificate import CertificateModel, RevokedCertificateModel
from .crl import CrlModel
from .ca import CaModel
from .credential import CredentialAlreadyExistsError, CredentialModel, CertificateChainOrderModel
from .domain import DomainModel, DomainAllowedCertificateProfileModel
from .spiffe import SpiffeIdentityAssignmentModel
from .devid_registration import DevIdRegistration
from .cert_profile import CertificateProfileModel
from .truststore import TruststoreModel, TruststoreOrderModel
from .issued_credential import (
    IssuedCredentialModel,
    RemoteIssuedCredentialModel,
    get_credential_for_certificate,
    get_credential_for_certificate_model,
    get_credential_for_serial_number,
)
from .ca_rollover import CaRolloverModel, CaRolloverState, CaRolloverStrategyType

__all__ = [
    'AttributeTypeAndValue',
    'CaModel',
    'CaRolloverModel',
    'CaRolloverState',
    'CaRolloverStrategyType',
    'CertificateExtension',
    'CertificateModel',
    'CertificateProfileModel',
    'CredentialAlreadyExistsError',
    'CredentialModel',
    'CrlModel',
    'DevIdRegistration',
    'DomainAllowedCertificateProfileModel',
    'DomainModel',
    'GeneralNameIpAddress',
    'IssuedCredentialModel',
    'RemoteIssuedCredentialModel',
    'RevokedCertificateModel',
    'SpiffeIdentityAssignmentModel',
    'TruststoreModel',
    'TruststoreOrderModel',
    'get_credential_for_certificate',
    'get_credential_for_certificate_model',
    'get_credential_for_serial_number',
]
