# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Service for OPC UA GDS Push operations."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import copy
import datetime as dt
import hashlib
import io
import ipaddress
import os
import socket
import ssl
import tempfile
from typing import TYPE_CHECKING, Any, ClassVar, NoReturn
from urllib.parse import urlparse

from asgiref.sync import sync_to_async
from asyncua import ua
from asyncua.client.client import Client
from asyncua.crypto import security_policies
from asyncua.ua.status_codes import StatusCodes, get_name_and_doc
from asyncua.ua.ua_binary import struct_from_binary, struct_to_binary
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509 import KeyUsage
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID
from django.conf import settings
from django.db import transaction
from trustpoint_core.oid import NamedCurve

from management.models.security import SecurityConfig
from pki.models import CertificateModel, IssuedCredentialModel, TruststoreOrderModel
from pki.models.ca_rollover import (
    CaRolloverModel,
    CaRolloverState,
    CaRolloverTrustlistDeployment,
)
from pki.models.certificate import RevokedCertificateModel
from pki.opc_ua_security_policy import (
    OPC_UA_SECURITY_POLICIES,
    OPC_UA_SECURITY_POLICY_PREFERENCE,
    UNSUPPORTED_ECC_SECURITY_POLICIES,
    OpcUaSecurityPolicyDefinition,
    policy_name_from_uri,
)
from pki.security_policy import (
    CryptographicPolicy,
    CryptographicPolicyError,
    enforce_cryptographic_policy,
    public_key_facts,
    signature_facts,
)
from pki.services.csr import parse_csr
from pki.services.revocation import revoke_certificate
from request.operation_processor import CertificateIssueProcessor
from request.profile_validator import ProfileValidator
from request.request_context import BaseCertificateRequestContext
from trustpoint.logger import LoggerMixin

if TYPE_CHECKING:
    from collections.abc import Mapping

    from asyncua.common.node import Node

    from devices.models import DeviceModel
    from pki.models import CaModel
    from pki.models.truststore import TruststoreModel

__all__ = ['GdsPushError', 'GdsPushService']


class GdsPushError(Exception):
    """Exception raised for GDS Push operation failures."""


class CertificateTypes:
    """OPC UA GDS Certificate Types (Section 7.8.4)."""

    ECC_APPLICATION_TYPE_ID = 23537
    ECC_NIST_P256_TYPE_ID = 23538
    ECC_NIST_P384_TYPE_ID = 23539
    ECC_BRAINPOOL_P256_TYPE_ID = 23540
    ECC_BRAINPOOL_P384_TYPE_ID = 23541
    ECC_CURVE25519_TYPE_ID = 23542
    ECC_CURVE448_TYPE_ID = 23543

    APPLICATION_CERTIFICATE = ua.NodeId.from_string('ns=0;i=12557')
    HTTPS_CERTIFICATE = ua.NodeId.from_string('ns=0;i=12558')
    RSA_MIN_APPLICATION_CERTIFICATE = ua.NodeId.from_string('ns=0;i=12559')
    RSA_SHA256_APPLICATION_CERTIFICATE = ua.NodeId.from_string('ns=0;i=12560')
    USER_CERTIFICATE = ua.NodeId.from_string('ns=0;i=19323')
    TLS_SERVER_CERTIFICATE = ua.NodeId.from_string('ns=0;i=19325')
    TLS_CLIENT_CERTIFICATE = ua.NodeId.from_string('ns=0;i=19326')
    ECC_NIST_P256_APPLICATION_CERTIFICATE = ua.NodeId.from_string('ns=0;i=23538')
    ECC_NIST_P384_APPLICATION_CERTIFICATE = ua.NodeId.from_string('ns=0;i=23539')
    ECC_BRAINPOOL_P256R1_APPLICATION_CERTIFICATE = ua.NodeId.from_string('ns=0;i=23540')
    ECC_BRAINPOOL_P384R1_APPLICATION_CERTIFICATE = ua.NodeId.from_string('ns=0;i=23541')

    # CertificateType subtypes that may be assigned to an application (Section 7.8.4).
    APPLICATION_TYPE_IDS = frozenset(
        {
            12557,  # ApplicationCertificateType
            12559,  # RsaMinApplicationCertificateType
            12560,  # RsaSha256ApplicationCertificateType
            23537,  # EccApplicationCertificateType
            23538,  # EccNistP256ApplicationCertificateType
            23539,  # EccNistP384ApplicationCertificateType
            23540,  # EccBrainpoolP256r1ApplicationCertificateType
            23541,  # EccBrainpoolP384r1ApplicationCertificateType
            23542,  # EccCurve25519ApplicationCertificateType
            23543,  # EccCurve448ApplicationCertificateType
        }
    )
    # CertificateGroupType.Purpose values that are not application certificates.
    NON_APPLICATION_PURPOSE_IDS = frozenset({12558, 19323, 19324, 19325, 19326})
    TYPE_NAMES: ClassVar[dict[int, str]] = {
        12557: 'ApplicationCertificateType',
        12558: 'HttpsCertificateType',
        12559: 'RsaMinApplicationCertificateType',
        12560: 'RsaSha256ApplicationCertificateType',
        19323: 'UserCertificateType',
        19325: 'TlsServerCertificateType',
        19326: 'TlsClientCertificateType',
        23537: 'EccApplicationCertificateType',
        23538: 'EccNistP256ApplicationCertificateType',
        23539: 'EccNistP384ApplicationCertificateType',
        23540: 'EccBrainpoolP256r1ApplicationCertificateType',
        23541: 'EccBrainpoolP384r1ApplicationCertificateType',
        23542: 'EccCurve25519ApplicationCertificateType',
        23543: 'EccCurve448ApplicationCertificateType',
    }
    DEFAULT_PROFILE_BY_TYPE_ID: ClassVar[dict[int, str]] = {
        12557: 'opc_ua',
        12559: 'opc_ua',
        12560: 'opc_ua',
        23537: 'opc_ua',
        23538: 'opc_ua',
        23539: 'opc_ua',
        23540: 'opc_ua',
        23541: 'opc_ua',
        12558: 'tls_server',
        19325: 'tls_server',
        19326: 'tls_client',
        19323: 'user_client',
    }
    TLS_SERVER_TYPE_IDS = frozenset({12558, 19324, 19325})
    TLS_CLIENT_TYPE_IDS = frozenset({19326})
    ECC_TYPE_CURVES: ClassVar[dict[int, NamedCurve]] = {
        23538: NamedCurve.SECP256R1,
        23539: NamedCurve.SECP384R1,
        23540: NamedCurve.BRAINPOOLP256R1,
        23541: NamedCurve.BRAINPOOLP384R1,
    }
    # Prefer SHA-256 RSA, then RSA minimum, then the named ECC curves.
    PREFERRED_APPLICATION_TYPE_IDS = (
        12560,
        12559,
        23538,
        23539,
        23540,
        23541,
        23542,
        23543,
        23537,
        12557,
    )


class GdsPushService(LoggerMixin):
    """Service for managing OPC UA GDS Push operations.

    This service handles secure communication with OPC UA servers and implements
    GDS Push workflows for certificate and trustlist management.

    Architecture:
    - Device provides connection info (IP, port)
    - Device's domain provides the CA hierarchy
    - Domain credential provides client authentication
    - Truststore (opc_trust_store) provides server validation
    - TrustList (CA chain + CRLs) gets pushed to server
    """

    device: DeviceModel
    server_url: str
    domain_credential: IssuedCredentialModel | None
    server_truststore: TruststoreModel | None

    def __init__(
        self,
        device: DeviceModel,
        *,
        insecure: bool = False,
    ) -> None:
        """Initialize GDS Push service.

        Args:
            device: The OPC UA device to manage. Must have:
                   - IP address and port configured
                   - Domain with issuing CA (for secure operations)
                   - Domain credential (for secure operations)
                   - GDS Push config with opc_trust_store (for secure operations)
            insecure: If True, skip authentication setup for discovery operations.

        Raises:
            GdsPushError: If device configuration is invalid.
        """
        self.device = device
        self._capabilities: dict[str, Any] = {}
        self._apply_changes_required = False
        self._apply_changes_attempted = False
        self._certificate_mutation_started = False
        self._last_trustlist_error = ''
        self._security_config: SecurityConfig | None = None
        self._validate_device_config()

        configured_url = (getattr(device.opc_ua_gds_push_config, 'opc_server_url', '') or '').strip()
        self.server_url = configured_url or (
            f'opc.tcp://{device.ip_address}:{device.opc_ua_gds_push_config.opc_server_port}'
        )

        if insecure:
            self.domain_credential = None
            self.server_truststore = None
            return

        self._setup_secure_mode()

    def _validate_device_config(self) -> None:
        """Validate device has required configuration.

        Raises:
            GdsPushError: If device configuration is invalid.
        """
        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        has_url = bool((getattr(config, 'opc_server_url', '') or '').strip())
        if config is None or (not has_url and (not self.device.ip_address or not config.opc_server_port)):
            msg = (
                f'Device "{self.device.common_name}" must have an IP address and OPC server port, '
                'or an OPC server URL configured'
            )
            self._raise_gds_push_error(msg)

    async def _get_security_config(self) -> SecurityConfig:
        """Return the central SecurityConfig, failing closed when it is not initialized."""
        if self._security_config is not None:
            return self._security_config
        config = await sync_to_async(SecurityConfig.objects.first)()
        if config is None:
            msg = 'Security configuration is not initialized; OPC UA GDS Push cannot select a policy.'
            raise GdsPushError(msg)
        self._security_config = config
        return config

    async def _get_cryptographic_policy(self) -> tuple[SecurityConfig, CryptographicPolicy]:
        """Return the central SecurityConfig and its immutable cryptographic policy snapshot."""
        config = await self._get_security_config()
        return config, CryptographicPolicy.from_config(config)

    async def _get_active_rollover(self) -> CaRolloverModel | None:
        """Return the active rollover for the device's current issuing CA."""
        device = await sync_to_async(lambda: self.device)()
        domain = await sync_to_async(lambda: device.domain)()
        issuing_ca = await sync_to_async(lambda: domain.issuing_ca)() if domain is not None else None
        if issuing_ca is None:
            return None
        return await sync_to_async(
            lambda: (
                CaRolloverModel.objects.filter(
                    old_issuing_ca=issuing_ca,
                    state__in=[CaRolloverState.PREPARATION, CaRolloverState.TRANSITION],
                )
                .select_related('new_issuing_ca')
                .first()
            )
        )()

    async def _device_has_rollover_trustlists(self, rollover: CaRolloverModel) -> bool:
        """Return whether this device has a verified deployment of both rollover TrustLists."""
        return await sync_to_async(
            lambda: CaRolloverTrustlistDeployment.objects.filter(
                rollover=rollover,
                device=self.device,
            ).exists()
        )()

    async def _device_has_rollover_certificate_replacement(self, rollover: CaRolloverModel) -> bool:
        """Return whether this device's replacement certificate was already verified."""
        return await sync_to_async(
            lambda: CaRolloverTrustlistDeployment.objects.filter(
                rollover=rollover,
                device=self.device,
                certificate_replaced_at__isnull=False,
            ).exists()
        )()

    async def _ca_material_fingerprints(self, ca: Any) -> set[str]:
        """Return SHA-256 fingerprints of a CA certificate and its CRL."""
        ca_cert_model = await sync_to_async(lambda ca=ca: ca.ca_certificate_model)()
        certificate = await sync_to_async(ca_cert_model.get_certificate_serializer().as_crypto)()
        fingerprints = {hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()}
        crl_pem = await sync_to_async(lambda ca=ca: ca.crl_pem)()
        if crl_pem:
            crl = x509.load_pem_x509_crl(crl_pem.encode())
            fingerprints.add(hashlib.sha256(crl.public_bytes(serialization.Encoding.DER)).hexdigest())
        return fingerprints

    async def _rollover_required_fingerprints(self, rollover: CaRolloverModel) -> set[str]:
        """Return the old and new CA certificate/CRL fingerprints required for a rollover."""
        old_ca = await sync_to_async(lambda: rollover.old_issuing_ca)()
        new_ca = await sync_to_async(lambda: rollover.new_issuing_ca)()
        required = await self._ca_material_fingerprints(old_ca)
        if new_ca is not None:
            required |= await self._ca_material_fingerprints(new_ca)
        return required

    async def _issuing_ca_for_certificate(self) -> Any:
        """Use the replacement CA only after both rollover TrustLists are deployed."""
        device = await sync_to_async(lambda: self.device)()
        domain = await sync_to_async(lambda: device.domain)()
        if domain is None:
            msg = f'Device "{device.common_name}" has no domain configured'
            raise GdsPushError(msg)
        rollover = await self._get_active_rollover()
        if rollover is not None:
            new_ca = await sync_to_async(lambda: rollover.new_issuing_ca)()
            if new_ca is not None and await self._device_has_rollover_trustlists(rollover):
                return new_ca
        issuing_ca = await sync_to_async(lambda: domain.issuing_ca)()
        if issuing_ca is None:
            msg = f'Domain "{domain.unique_name}" has no issuing CA configured'
            raise GdsPushError(msg)
        return issuing_ca

    async def _record_rollover_trustlist_deployment(
        self,
        rollover: CaRolloverModel,
        trustlists: Mapping[str, ua.TrustListDataType | None],
    ) -> bool:
        """Persist that this device received both old and new TrustLists in every group."""
        required = await self._rollover_required_fingerprints(rollover)
        if not trustlists or any(trustlist is None for trustlist in trustlists.values()):
            return False
        present = [
            self._trustlist_fingerprints(trustlist) for trustlist in trustlists.values() if trustlist is not None
        ]
        if not present or not all(required.issubset(fingerprints) for fingerprints in present):
            return False
        await sync_to_async(CaRolloverTrustlistDeployment.objects.update_or_create)(
            rollover=rollover,
            device=self.device,
        )
        return True

    async def _installed_application_certificates(self) -> list[bytes] | None:
        """Return every installed application certificate, including types forbidden by SecurityConfig."""
        try:
            client = await self._create_secure_client()
            async with client:
                server_node = client.get_node('ns=0;i=2253')
                server_config = await server_node.get_child('ServerConfiguration')
                cert_groups_node = await server_config.get_child('CertificateGroups')
                certificates: list[bytes] = []
                for group_node in await cert_groups_node.get_children():
                    name = await group_node.read_browse_name()
                    purpose, certificate_types = await self._read_group_properties(group_node)
                    if not self._is_application_group(name.Name, purpose, certificate_types):
                        continue
                    group_certificates = await self._read_group_certificates(client, group_node.nodeid)
                    if group_certificates is None:
                        return None
                    certificates.extend(bytes(der) for der in group_certificates.values())
                return certificates
        except Exception as e:  # noqa: BLE001
            self.logger.warning('Could not read installed certificates for the rollover gate: %s', e)
            return None

    async def _record_rollover_certificate_replacement(self, rollover: CaRolloverModel) -> bool:
        """Record replacement only when every installed application certificate uses the new CA."""
        new_ca = await sync_to_async(lambda: rollover.new_issuing_ca)()
        if new_ca is None:
            return False
        new_ca_model = await sync_to_async(lambda: new_ca.ca_certificate_model)()
        if new_ca_model is None:
            return False
        ca_certificate = await sync_to_async(new_ca_model.get_certificate_serializer().as_crypto)()
        installed = await self._installed_application_certificates()
        if not installed or not all(self._slot_issued_by(der, ca_certificate) for der in installed):
            self.logger.info(
                'Rollover certificate replacement is not complete for device %s; not recording it.',
                self.device.pk,
            )
            return False
        updated = await sync_to_async(
            CaRolloverTrustlistDeployment.objects.filter(
                rollover=rollover,
                device=self.device,
            ).update
        )(certificate_replaced_at=dt.datetime.now(dt.UTC))
        return bool(updated)

    def _setup_secure_mode(self) -> None:
        """Setup credentials and truststore for secure operations.

        Raises:
            GdsPushError: If secure configuration is incomplete.
        """
        self.domain_credential = self._get_domain_credential()

        self.server_truststore = self._get_server_truststore()

    def _get_domain_credential(self) -> IssuedCredentialModel:
        """Get domain credential from device for client authentication.

        Returns:
            The most recent valid domain credential.

        Raises:
            GdsPushError: If no valid domain credential found.
        """
        credentials = IssuedCredentialModel.objects.filter(
            device=self.device, issued_credential_type=IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL
        ).order_by('-created_at')

        if not credentials.exists():
            msg = (
                f'No domain credential found for device "{self.device.common_name}". '
                f'Please issue a domain credential first.'
            )
            raise GdsPushError(msg)

        credential = credentials.first()
        if credential is None:
            msg = 'Failed to retrieve domain credential'
            raise GdsPushError(msg)

        return credential

    def _get_server_truststore(self) -> TruststoreModel:
        """Get truststore containing OPC UA server certificate.

        This truststore is used to validate the OPC UA server during connection.

        Returns:
            Truststore from the device's OPC UA GDS Push configuration.

        Raises:
            GdsPushError: If truststore not configured or empty.
        """
        if not hasattr(self.device, 'opc_ua_gds_push_config'):
            msg = f'Device "{self.device.common_name}" has no OPC UA GDS Push config'
            raise GdsPushError(msg)

        if not self.device.opc_ua_gds_push_config.opc_trust_store:
            msg = (
                f'Device "{self.device.common_name}" GDS Push config has no OPC UA '
                f'server truststore (opc_trust_store) configured'
            )
            raise GdsPushError(msg)

        truststore = self.device.opc_ua_gds_push_config.opc_trust_store

        cert_count = truststore.truststoreordermodel_set.count()
        if cert_count == 0:
            msg = (
                f'Server truststore "{truststore.unique_name}" is empty. '
                f'Please add the OPC UA server certificate to the truststore.'
            )
            raise GdsPushError(msg)

        return truststore

    # ========================================================================
    # TrustList Building (CA Chain + CRLs)
    # ========================================================================

    async def _build_ca_chain(self) -> list[CaModel]:
        """Build CA certificate chain from device's domain issuing CA to root.

        Returns:
            List of CA models from issuing CA to root CA.

        Raises:
            GdsPushError: If chain is incomplete or invalid.
        """
        device = await sync_to_async(lambda: self.device)()
        domain = await sync_to_async(lambda: device.domain)()

        if not domain:
            msg = f'Device "{device.common_name}" has no domain configured'
            raise GdsPushError(msg)

        issuing_ca = await sync_to_async(lambda: domain.issuing_ca)()
        if not issuing_ca:
            msg = f'Domain "{domain.unique_name}" has no issuing CA configured'
            raise GdsPushError(msg)

        chain = list(await sync_to_async(issuing_ca.get_ca_chain_from_truststore)())
        rollover = await self._get_active_rollover()
        new_ca = await sync_to_async(lambda: rollover.new_issuing_ca)() if rollover is not None else None
        if new_ca is not None:
            new_chain = await sync_to_async(new_ca.get_ca_chain_from_truststore)()
            seen = {ca.pk for ca in chain if ca.pk is not None}
            for ca in new_chain:
                if ca.pk not in seen:
                    chain.append(ca)
                    seen.add(ca.pk)
        return chain

    @staticmethod
    def _validate_ca_material(
        certificate: x509.Certificate,
        ca_name: str,
        *,
        has_crl: bool,
    ) -> None:
        """Reject CA certificates that cannot sign certificates or CRLs."""
        try:
            basic_constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound as e:
            msg = f'CA "{ca_name}" has no BasicConstraints extension.'
            raise GdsPushError(msg) from e
        if not basic_constraints.ca:
            msg = f'CA "{ca_name}" is not marked as a CA in BasicConstraints.'
            raise GdsPushError(msg)

        try:
            key_usage: x509.KeyUsage | None = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            key_usage = None
        if key_usage is not None:
            if not key_usage.key_cert_sign:
                msg = f'CA "{ca_name}" does not permit certificate signing (keyCertSign).'
                raise GdsPushError(msg)
            if has_crl and not key_usage.crl_sign:
                msg = f'CA "{ca_name}" does not permit CRL signing (cRLSign) but a CRL is included.'
                raise GdsPushError(msg)

    async def _build_additional_trust_material(self) -> tuple[list[bytes], list[bytes]]:
        """Load explicitly configured additional trust certificates."""
        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        truststore = getattr(config, 'opc_gds_push_additional_trust_store', None) if config is not None else None
        if truststore is None:
            return [], []
        orders = await sync_to_async(
            lambda: list(truststore.truststoreordermodel_set.order_by('order').select_related('certificate'))
        )()
        trusted: list[bytes] = []
        issuers: list[bytes] = []
        for order in orders:
            cert_model = order.certificate
            certificate = await sync_to_async(lambda model=cert_model: model.get_certificate_serializer().as_crypto())()
            certificate_der = certificate.public_bytes(serialization.Encoding.DER)
            if certificate.subject == certificate.issuer:
                trusted.append(certificate_der)
            else:
                issuers.append(certificate_der)
        return trusted, issuers

    @staticmethod
    def _validate_crl(
        crl: x509.CertificateRevocationList,
        ca_certificate: x509.Certificate,
        ca_name: str,
    ) -> None:
        """Reject invalid, future-dated and non-complete CRLs before deployment."""
        try:
            crl.extensions.get_extension_for_class(x509.DeltaCRLIndicator)
        except x509.ExtensionNotFound:
            pass
        else:
            msg = f'CA "{ca_name}" provides a delta CRL; a complete CRL is required for OPC UA.'
            raise GdsPushError(msg)

        try:
            issuing_distribution_point = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
            indirect = bool(issuing_distribution_point.indirect_crl)
        except x509.ExtensionNotFound:
            indirect = False
        if indirect:
            msg = f'CA "{ca_name}" provides an indirect CRL; it cannot be treated as a complete issuer CRL.'
            raise GdsPushError(msg)

        if not crl.is_signature_valid(
            ca_certificate.public_key()  # type: ignore[arg-type]  # excludes key-agreement keys
        ):
            msg = f'CRL for CA "{ca_name}" is not signed by that CA.'
            raise GdsPushError(msg)

        if crl.next_update_utc is None:
            msg = f'CRL for CA "{ca_name}" has no nextUpdate; a bounded CRL is required for OPC UA.'
            raise GdsPushError(msg)

        now = dt.datetime.now(dt.UTC)
        if crl.last_update_utc and crl.last_update_utc > now + dt.timedelta(minutes=5):
            msg = f'CRL for CA "{ca_name}" has a thisUpdate in the future: {crl.last_update_utc.isoformat()}'
            raise GdsPushError(msg)
        if crl.next_update_utc < now:
            msg = (
                f'CRL for CA "{ca_name}" has expired. '
                f'Next update was: {crl.next_update_utc.isoformat()}, '
                f'Current time: {now.isoformat()}'
            )
            raise GdsPushError(msg)

    async def _build_trustlist_for_server(self) -> ua.TrustListDataType:  # noqa: PLR0915
        """Build OPC UA TrustList to push to server.

        The TrustList tells the OPC UA server which CAs to trust for client
        certificate validation. The root is the trust anchor
        (TrustedCertificates/TrustedCrls); issuing and intermediate CAs are
        chain material (IssuerCertificates/IssuerCrls). All CA CRLs are
        mandatory.

        Returns:
            TrustListDataType ready to push to server.

        Raises:
            GdsPushError: If trustlist cannot be built, any CA is missing a CRL,
                         or any CRL is expired.
        """
        ca_chain = await self._build_ca_chain()
        if not ca_chain:
            msg = 'CA chain is empty; cannot build the OPC UA TrustList.'
            raise GdsPushError(msg)

        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        require_crls = bool(getattr(config, 'opc_gds_push_require_crls', True))

        # get_ca_chain_from_truststore returns issuing CA -> root.
        chain_material: list[tuple[bytes, bytes | None, x509.Certificate]] = []
        for ca in ca_chain:
            ca_cert_model = await sync_to_async(lambda ca=ca: ca.ca_certificate_model)()

            ca_cert_crypto = await sync_to_async(ca_cert_model.get_certificate_serializer().as_crypto)()
            ca_cert_der = ca_cert_crypto.public_bytes(encoding=serialization.Encoding.DER)

            crl_pem = await sync_to_async(lambda ca=ca: ca.crl_pem)()
            if not crl_pem:
                if require_crls:
                    msg = (
                        f'CA "{ca.unique_name}" has no CRL configured. CRL is mandatory for OPC UA GDS Push trustlist.'
                    )
                    raise GdsPushError(msg)
                self.logger.warning(
                    'CA "%s" has no CRL; continuing because CRLs are optional for this device',
                    ca.unique_name,
                )
                self._validate_ca_material(ca_cert_crypto, ca.unique_name, has_crl=False)
                chain_material.append((ca_cert_der, None, ca_cert_crypto))
                continue

            try:
                crl_crypto = x509.load_pem_x509_crl(crl_pem.encode())
            except Exception as e:
                msg = f'Failed to load CRL for CA "{ca.unique_name}": {e}'
                raise GdsPushError(msg) from e

            self._validate_crl(crl_crypto, ca_cert_crypto, ca.unique_name)

            self._validate_ca_material(ca_cert_crypto, ca.unique_name, has_crl=True)
            crl_der = crl_crypto.public_bytes(encoding=serialization.Encoding.DER)
            chain_material.append((ca_cert_der, crl_der, ca_cert_crypto))

        additional_trusted, additional_issuers = await self._build_additional_trust_material()

        trusted_certificates: list[bytes] = []
        trusted_crls: list[bytes] = []
        issuer_certificates: list[bytes] = []
        issuer_crls: list[bytes] = []
        chain_subjects = {certificate.subject for _der, _crl, certificate in chain_material}
        for certificate_der, entry_crl_der, certificate in chain_material:
            # A certificate is an anchor when it is self-signed or its issuer is not part of the
            # supplied chain. The latter covers cross-signed roots and truncated chains.
            if certificate.subject == certificate.issuer or certificate.issuer not in chain_subjects:
                trusted_certificates.append(certificate_der)
                if entry_crl_der is not None:
                    trusted_crls.append(entry_crl_der)
            else:
                issuer_certificates.append(certificate_der)
                if entry_crl_der is not None:
                    issuer_crls.append(entry_crl_der)
        trusted_certificates.extend(additional_trusted)
        issuer_certificates.extend(additional_issuers)

        trustlist = ua.TrustListDataType()
        trustlist.SpecifiedLists = ua.TrustListMasks.All
        trustlist.TrustedCertificates = list(dict.fromkeys(trusted_certificates))
        trustlist.TrustedCrls = list(dict.fromkeys(trusted_crls))
        trusted_set = set(trustlist.TrustedCertificates)
        trustlist.IssuerCertificates = [cert for cert in dict.fromkeys(issuer_certificates) if cert not in trusted_set]
        trustlist.IssuerCrls = list(dict.fromkeys(issuer_crls))

        return trustlist

    # ========================================================================
    # OPC UA Client Creation & Connection
    # ========================================================================

    async def _get_client_credentials(self) -> tuple[x509.Certificate, bytes]:
        """Get client certificate and private key from domain credential.

        Returns:
            Tuple of (certificate crypto object, private key PEM bytes).

        Raises:
            GdsPushError: If credentials are invalid.
        """
        if self.domain_credential is None:
            msg = 'No domain credential available'
            raise GdsPushError(msg)

        domain_cred = self.domain_credential

        is_valid, reason = await sync_to_async(domain_cred.is_valid_domain_credential)()
        if not is_valid:
            msg = f'Invalid domain credential: {reason}'
            raise GdsPushError(msg)

        credential = await sync_to_async(lambda: domain_cred.credential)()
        cert_model = await sync_to_async(lambda: credential.certificate)()

        if not cert_model:
            msg = 'Domain credential has no certificate'
            raise GdsPushError(msg)

        cert_crypto = await sync_to_async(cert_model.get_certificate_serializer().as_crypto)()

        self._validate_client_certificate(cert_crypto)

        try:
            key_crypto = await sync_to_async(credential.get_private_key)()
        except RuntimeError as e:
            msg = f'Failed to get private key: {e}'
            raise GdsPushError(msg) from e

        self._verify_certificate_key_match(cert_crypto, key_crypto)

        key_pem = key_crypto.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        return cert_crypto, key_pem

    async def _build_client_certificate_chain(self) -> bytes:
        """Build complete client certificate chain in PEM format.

        OPC UA servers need the full chain to validate the client certificate.
        The chain includes: client cert + issuing CA + intermediate CAs + root CA.

        Returns:
            Complete certificate chain in PEM format (client cert + CA chain).

        Raises:
            GdsPushError: If chain cannot be built.
        """
        if self.domain_credential is None:
            msg = 'No domain credential available'
            raise GdsPushError(msg)

        domain_cred = self.domain_credential

        credential = await sync_to_async(lambda: domain_cred.credential)()
        cert_model = await sync_to_async(lambda: credential.certificate)()

        if not cert_model:
            msg = 'Domain credential has no certificate'
            raise GdsPushError(msg)

        client_cert = await sync_to_async(cert_model.get_certificate_serializer().as_crypto)()

        chain_pems = [client_cert.public_bytes(encoding=serialization.Encoding.PEM)]

        ca_chain = await self._build_ca_chain()
        for ca in ca_chain:
            ca_cert_model = await sync_to_async(lambda ca=ca: ca.ca_certificate_model)()
            ca_cert = await sync_to_async(ca_cert_model.get_certificate_serializer().as_crypto)()
            chain_pems.append(ca_cert.public_bytes(encoding=serialization.Encoding.PEM))

        return b''.join(chain_pems)

    def _verify_certificate_key_match(
        self,
        cert: x509.Certificate,
        private_key: Any,
    ) -> None:
        """Verify that certificate and private key are a matching pair.

        Args:
            cert: The certificate.
            private_key: The private key.

        Raises:
            GdsPushError: If certificate and key don't match.
        """
        cert_public_key = cert.public_key()
        private_public_key = private_key.public_key()

        cert_public_bytes = cert_public_key.public_bytes(
            encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        private_public_bytes = private_public_key.public_bytes(
            encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        if cert_public_bytes != private_public_bytes:
            msg = 'Certificate and private key do not match (public keys differ)'
            raise GdsPushError(msg)

    def _validate_client_certificate(self, cert: x509.Certificate) -> None:  # noqa: C901, PLR0912
        """Validate client certificate meets OPC UA requirements.

        Args:
            cert: The client certificate to validate.

        Raises:
            GdsPushError: If certificate doesn't meet OPC UA requirements.
        """
        issues = []

        now = dt.datetime.now(tz=dt.UTC)
        if cert.not_valid_before_utc > now:
            issues.append(f'Certificate not yet valid (valid from: {cert.not_valid_before_utc.isoformat()})')
        if cert.not_valid_after_utc < now:
            issues.append(f'Certificate expired (valid until: {cert.not_valid_after_utc.isoformat()})')

        try:
            key_usage_value = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
            if isinstance(key_usage_value, KeyUsage):
                required_usages = {
                    'digital_signature': key_usage_value.digital_signature,
                    'content_commitment': key_usage_value.content_commitment,
                }
                if isinstance(cert.public_key(), rsa.RSAPublicKey):
                    required_usages.update(
                        {
                            'key_encipherment': key_usage_value.key_encipherment,
                            'data_encipherment': key_usage_value.data_encipherment,
                        }
                    )
                missing_usages = [name for name, present in required_usages.items() if not present]
                if missing_usages:
                    issues.append(f'Missing required key usages: {", ".join(missing_usages)}')
        except x509.ExtensionNotFound:
            issues.append('Key Usage extension is missing (required for OPC UA)')

        try:
            ext_key_usage_value = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
            if not isinstance(ext_key_usage_value, x509.ExtendedKeyUsage):
                issues.append('Extended Key Usage extension has an unexpected value')
            elif ExtendedKeyUsageOID.CLIENT_AUTH not in ext_key_usage_value:
                issues.append('Certificate missing CLIENT_AUTH extended key usage')
        except x509.ExtensionNotFound:
            issues.append('Extended Key Usage extension is missing (should have CLIENT_AUTH)')

        try:
            san_value = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            if isinstance(san_value, x509.SubjectAlternativeName):
                has_uri = any(isinstance(gn, x509.UniformResourceIdentifier) for gn in san_value)
                if not has_uri:
                    issues.append('Certificate SAN has no URI (application URI required for OPC UA)')
        except x509.ExtensionNotFound:
            issues.append('Subject Alternative Name extension is missing (required for OPC UA)')

        if issues:
            msg = (
                f'Client certificate does not meet OPC UA requirements:\n'
                f'{chr(10).join(f"  - {issue}" for issue in issues)}'
            )
            raise GdsPushError(msg)

    @staticmethod
    def _san_values(cert_or_csr: Any) -> tuple[set[str], set[str], set[str]]:
        """Return the URI, DNS and IP SAN values of a certificate or CSR."""
        uris: set[str] = set()
        dns_names: set[str] = set()
        ip_addresses: set[str] = set()
        try:
            san = cert_or_csr.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        except x509.ExtensionNotFound:
            return uris, dns_names, ip_addresses
        if not isinstance(san, x509.SubjectAlternativeName):
            return uris, dns_names, ip_addresses
        for general_name in san:
            if isinstance(general_name, x509.UniformResourceIdentifier):
                uris.add(general_name.value)
            elif isinstance(general_name, x509.DNSName):
                dns_names.add(general_name.value.casefold())
            elif isinstance(general_name, x509.IPAddress):
                ip_addresses.add(str(general_name.value))
        return uris, dns_names, ip_addresses

    @staticmethod
    def _name_value(value: str | bytes) -> str:
        """Return a DN attribute value as text."""
        return value.decode('utf-8', errors='replace') if isinstance(value, bytes) else value

    def _validate_issued_certificate_policy(
        self,
        certificate: x509.Certificate,
        policy: CryptographicPolicy,
    ) -> None:
        """Preflight the issued certificate against the central SecurityConfig."""
        try:
            enforce_cryptographic_policy(
                policy,
                key=public_key_facts(certificate.public_key()),
                signature=signature_facts(certificate),
            )
        except CryptographicPolicyError as e:
            msg = f'Issued certificate violates the active security policy: {e}'
            self._raise_gds_push_error(msg)

    async def _validate_csr_identity(  # noqa: C901, PLR0912, PLR0915
        self,
        csr: x509.CertificateSigningRequest,
        *,
        expect_new_key: bool = False,
        current_certificate_der: bytes | None = None,
    ) -> None:
        """Validate that the CSR preserves the server's identity and SANs."""
        uris, dns_names, ip_addresses = self._san_values(csr)
        if len(uris) != 1:
            msg = f'Server CSR must contain exactly one ApplicationUri SAN; found {len(uris)}.'
            self._raise_gds_push_error(msg)
        if not dns_names and not ip_addresses:
            msg = 'Server CSR must contain at least one DNS or IP SAN.'
            self._raise_gds_push_error(msg)

        common_names = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not common_names:
            msg = 'Server CSR has no Common Name; the certificate must identify the application.'
            self._raise_gds_push_error(msg)

        _, policy = await self._get_cryptographic_policy()
        try:
            enforce_cryptographic_policy(
                policy,
                key=public_key_facts(csr.public_key()),
                signature=signature_facts(csr),
            )
        except CryptographicPolicyError as e:
            msg = f'Server CSR violates the active security policy: {e}'
            self._raise_gds_push_error(msg)

        current: x509.Certificate | None = None
        if current_certificate_der is not None:
            try:
                current = x509.load_der_x509_certificate(current_certificate_der)
            except ValueError:
                msg = 'The mapped Application Credential certificate could not be parsed.'
                self._raise_gds_push_error(msg)
        elif self.server_truststore is not None:
            try:
                current = x509.load_der_x509_certificate(await self._get_server_certificate())
            except GdsPushError:
                self.logger.debug('No current server certificate available for CSR identity comparison')

        if current is None:
            return

        current_uris, current_dns, current_ips = self._san_values(current)
        if current_uris and not uris.issubset(current_uris):
            msg = (
                f'CSR ApplicationUri {sorted(uris)} does not match the current server certificate '
                f'{sorted(current_uris)}.'
            )
            self._raise_gds_push_error(msg)

        current_cn = current.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        csr_cn = self._name_value(common_names[0].value)
        if current_cn and csr_cn.casefold() != self._name_value(current_cn[0].value).casefold():
            msg = (
                f'CSR Common Name "{csr_cn}" does not match the current certificate '
                f'"{self._name_value(current_cn[0].value)}". Some servers reject a changed CN.'
            )
            self._raise_gds_push_error(msg)

        missing_dns = current_dns - dns_names
        missing_ips = current_ips - ip_addresses
        if missing_dns or missing_ips:
            msg = (
                'CSR does not preserve the current server certificate SANs: '
                f'missing DNS {sorted(missing_dns)}, IP {sorted(missing_ips)}.'
            )
            self._raise_gds_push_error(msg)

        if current_uris or current_dns or current_ips:
            extra_uris = uris - current_uris
            extra_dns = dns_names - current_dns
            extra_ips = ip_addresses - current_ips
            if extra_uris or extra_dns or extra_ips:
                msg = (
                    'CSR requests identities that are not present in the current server certificate: '
                    f'URI {sorted(extra_uris)}, DNS {sorted(extra_dns)}, IP {sorted(extra_ips)}. '
                    'An identity change must be authorized explicitly.'
                )
                self._raise_gds_push_error(msg)

        if expect_new_key:
            csr_key = csr.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            current_key = current.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            if csr_key == current_key:
                msg = 'Server ignored RegeneratePrivateKey; the CSR still uses the current public key.'
                self._raise_gds_push_error(msg)

    def _extract_application_uri(self, cert: x509.Certificate) -> str:
        """Extract application URI from certificate.

        Args:
            cert: The certificate to extract from.

        Returns:
            The application URI.

        Raises:
            GdsPushError: If no application URI found.
        """
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            for general_name in san.value:  # type: ignore[attr-defined]
                if isinstance(general_name, x509.UniformResourceIdentifier):
                    return general_name.value
        except x509.ExtensionNotFound:
            pass

        msg = 'No application URI found in domain credential certificate'
        raise GdsPushError(msg)

    async def _get_server_certificate(self) -> bytes:  # noqa: C901, PLR0912, PLR0915
        """Get the OPC UA server certificate used to authenticate the secure channel.

        In pinned mode the certificate at truststore order 0 is used. In CA mode the
        current server certificate is fetched from discovery and accepted only when it
        chains to a certificate in the truststore, so server certificate rotation does
        not require editing the truststore first.

        Returns:
            Server certificate in DER format.

        Raises:
            GdsPushError: If truststore is empty, misconfigured or the CA chain is invalid.
        """
        if self.server_truststore is None:
            msg = 'No server truststore configured'
            raise GdsPushError(msg)

        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        mode = getattr(config, 'opc_gds_push_server_validation', 'pinned') or 'pinned'
        if mode == 'ca':
            return await self._get_server_certificate_via_ca()

        server_truststore = self.server_truststore

        try:
            await sync_to_async(lambda: server_truststore.truststoreordermodel_set.get(order=0))()
        except Exception as e:
            msg = f'Server truststore "{server_truststore.unique_name}" has no certificate at order 0: {e}'
            raise GdsPushError(msg) from e

        orders = await sync_to_async(
            lambda: list(server_truststore.truststoreordermodel_set.order_by('order').select_related('certificate'))
        )()
        if not orders:
            msg = f'Server truststore "{server_truststore.unique_name}" has no certificate at order 0.'
            raise GdsPushError(msg)
        if not any(order.order == 0 for order in orders):
            msg = f'Server truststore "{server_truststore.unique_name}" has no certificate at order 0.'
            raise GdsPushError(msg)

        pinned: list[tuple[x509.Certificate, bytes]] = []
        for order in orders:
            cert_model = order.certificate
            cert_crypto = await sync_to_async(cert_model.get_certificate_serializer().as_crypto)()
            pinned.append((cert_crypto, cert_crypto.public_bytes(encoding=serialization.Encoding.DER)))

        leaf_pins = [(cert, der) for cert, der in pinned if not self._is_ca_certificate(cert)]
        if len(leaf_pins) > 1:
            fingerprints = {cert.fingerprint(hashes.SHA256()) for cert, _der in leaf_pins}
            discovery = self._create_insecure_client()
            try:
                endpoints = await discovery.connect_and_get_server_endpoints()
            except Exception as e:  # noqa: BLE001
                self.logger.debug('Pinned certificate discovery failed, using order 0: %s', e)
            else:
                for endpoint in endpoints:
                    blob = bytes(endpoint.ServerCertificate or b'')
                    if not blob:
                        continue
                    try:
                        leaf_der = self._first_der_certificate(blob)
                        leaf = x509.load_der_x509_certificate(leaf_der)
                    except (ValueError, GdsPushError):
                        continue
                    if leaf.fingerprint(hashes.SHA256()) in fingerprints:
                        self.logger.info(
                            'Using pinned server certificate: %s (%d bytes)',
                            leaf.subject.rfc4514_string(),
                            len(leaf_der),
                        )
                        return leaf_der
            finally:
                with contextlib.suppress(Exception):
                    await discovery.disconnect()

        cert_crypto, cert_der = pinned[0]
        if self._is_ca_certificate(cert_crypto):
            self.logger.warning(
                'Certificate at order 0 appears to be a CA certificate. '
                'Server certificate should be at order 0, followed by CA certificates.'
            )

        self.logger.info('Using server certificate: %s (%d bytes)', cert_crypto.subject.rfc4514_string(), len(cert_der))

        return cert_der

    async def _load_server_truststore_certificates(self) -> list[x509.Certificate]:
        """Load every certificate from the configured server truststore."""
        truststore = self.server_truststore
        if truststore is None:
            msg = 'No server truststore configured'
            raise GdsPushError(msg)
        orders = await sync_to_async(
            lambda: list(truststore.truststoreordermodel_set.order_by('order').select_related('certificate'))
        )()
        certificates: list[x509.Certificate] = []
        for order in orders:
            cert_model = order.certificate
            certificates.append(
                await sync_to_async(lambda model=cert_model: model.get_certificate_serializer().as_crypto())()
            )
        return certificates

    @staticmethod
    def _first_der_certificate(blob: bytes) -> bytes:
        """Peel the leading certificate out of a possibly chained DER blob."""
        if len(blob) < 4:  # noqa: PLR2004
            msg = 'Server returned an empty certificate'
            raise GdsPushError(msg)
        length = int.from_bytes(blob[2:4], byteorder='big', signed=False) + 4
        return blob[:length]

    def _validate_server_certificate_chain(  # noqa: C901
        self,
        leaf: x509.Certificate,
        trusted: list[x509.Certificate],
    ) -> None:
        """Verify that the server leaf chains to a certificate in the truststore."""
        now = dt.datetime.now(dt.UTC)

        def check_validity(certificate: x509.Certificate) -> None:
            if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
                msg = f'Certificate "{certificate.subject.rfc4514_string()}" is not currently valid.'
                raise GdsPushError(msg)

        def fingerprint(certificate: x509.Certificate) -> bytes:
            return certificate.fingerprint(hashes.SHA256())

        trusted_fingerprints = {fingerprint(cert) for cert in trusted}
        check_validity(leaf)
        if fingerprint(leaf) in trusted_fingerprints and leaf.subject == leaf.issuer:
            return

        current = leaf
        seen = {fingerprint(leaf)}
        for _ in range(len(trusted) + 1):
            if current.subject == current.issuer:
                if fingerprint(current) in trusted_fingerprints:
                    return
                break
            issuer = None
            for candidate in trusted:
                if candidate.subject != current.issuer or fingerprint(candidate) in seen:
                    continue
                try:
                    current.verify_directly_issued_by(candidate)
                except (InvalidSignature, ValueError, TypeError):
                    continue
                issuer = candidate
                break
            if issuer is None:
                break
            check_validity(issuer)
            seen.add(fingerprint(issuer))
            if fingerprint(issuer) in trusted_fingerprints:
                return
            current = issuer

        msg = 'Server certificate does not chain to a certificate in the configured truststore.'
        raise GdsPushError(msg)

    @staticmethod
    def _is_ca_certificate(certificate: x509.Certificate) -> bool:
        """Return whether the certificate is a CA certificate."""
        try:
            return bool(certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        except x509.ExtensionNotFound:
            return False

    @staticmethod
    def _host_matches_certificate(host: str, dns_names: set[str], ip_addresses: set[str]) -> bool:
        """Match a connection host against certificate DNS/IP SANs, including a single-label wildcard."""
        host = host.casefold().strip('[]')
        try:
            if str(ipaddress.ip_address(host)) in ip_addresses:
                return True
        except ValueError:
            pass
        if host in dns_names:
            return True
        if '.' in host:
            parent = host.split('.', 1)[1]
            if '.' in parent:
                return f'*.{parent}' in dns_names
        return False

    def _validate_discovered_server_identity(
        self,
        leaf: x509.Certificate,
        endpoint: Any,
        trusted: list[x509.Certificate],
    ) -> None:
        """Bind a CA-validated leaf to the expected application identity.

        The truststore's previous non-CA leaf (when present) is the independently
        established identity. Otherwise the endpoint's own advertised identity and
        host are checked, so a certificate issued by the trusted CA for another
        application or host is still rejected.
        """
        uris, dns_names, ip_addresses = self._san_values(leaf)
        if len(uris) != 1:
            msg = 'Discovered server certificate must contain exactly one ApplicationUri SAN.'
            raise GdsPushError(msg)

        endpoint_server = getattr(endpoint, 'Server', None)
        endpoint_uri = getattr(endpoint_server, 'ApplicationUri', None)
        if not isinstance(endpoint_uri, str):
            endpoint_uri = None
        if endpoint_uri and endpoint_uri not in uris:
            msg = (
                f'Discovered server certificate ApplicationUri {sorted(uris)} does not match the '
                f'advertised application URI "{endpoint_uri}".'
            )
            raise GdsPushError(msg)

        expected_identities = [cert for cert in trusted if not self._is_ca_certificate(cert)]
        if expected_identities:
            for expected in expected_identities:
                expected_uris, expected_dns, expected_ips = self._san_values(expected)
                expected_cn = expected.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                leaf_cn = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                cn_matches = (
                    not expected_cn
                    or not leaf_cn
                    or self._name_value(leaf_cn[0].value).casefold()
                    == self._name_value(expected_cn[0].value).casefold()
                )
                if (
                    (not expected_uris or expected_uris == uris)
                    and cn_matches
                    and expected_dns.issubset(dns_names)
                    and expected_ips.issubset(ip_addresses)
                ):
                    return
            msg = 'Discovered server certificate does not preserve the identity in the configured truststore.'
            raise GdsPushError(msg)

        configured_host = urlparse(self.server_url).hostname
        if configured_host and not self._host_matches_certificate(configured_host, dns_names, ip_addresses):
            msg = (
                f'Discovered server certificate does not contain the configured endpoint host '
                f'"{configured_host}". Store the current leaf in the truststore to authorize a planned identity change.'
            )
            raise GdsPushError(msg)

        endpoint_url = getattr(endpoint, 'EndpointUrl', None)
        if isinstance(endpoint_url, str) and endpoint_url:
            host = urlparse(endpoint_url).hostname
            if host and not self._host_matches_certificate(host, dns_names, ip_addresses):
                msg = f'Discovered server certificate does not contain the endpoint host "{host}".'
                raise GdsPushError(msg)

    async def _get_server_certificate_via_ca(self) -> bytes:
        """Fetch the current server certificate and validate it against the truststore CA chain."""
        trusted = await self._load_server_truststore_certificates()
        discovery = self._create_insecure_client()
        try:
            endpoints = await discovery.connect_and_get_server_endpoints()
        except Exception as e:
            msg = f'Could not discover the server certificate: {e}'
            raise GdsPushError(msg) from e
        finally:
            with contextlib.suppress(Exception):
                await discovery.disconnect()

        errors: list[str] = []
        for endpoint in endpoints:
            blob = bytes(endpoint.ServerCertificate or b'')
            if not blob:
                continue
            try:
                leaf_der = self._first_der_certificate(blob)
                leaf = x509.load_der_x509_certificate(leaf_der)
                self._validate_server_certificate_chain(leaf, trusted)
                self._validate_discovered_server_identity(leaf, endpoint, trusted)
            except Exception as e:  # noqa: BLE001
                errors.append(str(e))
                continue
            self.logger.info(
                'Using CA-validated server certificate: %s (%d bytes)',
                leaf.subject.rfc4514_string(),
                len(leaf_der),
            )
            return leaf_der

        detail = f': {errors[0]}' if errors else ''
        msg = f'No server certificate advertised by the endpoint chains to the configured truststore{detail}'
        raise GdsPushError(msg)

    _SECURITY_POLICIES: ClassVar[dict[str, type[security_policies.SecurityPolicy]]] = {
        'Aes256Sha256RsaPss': security_policies.SecurityPolicyAes256Sha256RsaPss,
        'Aes128Sha256RsaOaep': security_policies.SecurityPolicyAes128Sha256RsaOaep,
        'Basic256Sha256': security_policies.SecurityPolicyBasic256Sha256,
        'Basic256': security_policies.SecurityPolicyBasic256,
        'Basic128Rsa15': security_policies.SecurityPolicyBasic128Rsa15,
    }

    def _policy_incompatibility(
        self,
        definition: OpcUaSecurityPolicyDefinition,
        policy: CryptographicPolicy,
        client_certificate: x509.Certificate,
        server_certificate: x509.Certificate,
    ) -> list[str]:
        """Return why a policy cannot be used with the active SecurityConfig and certificates."""
        reasons: list[str] = []
        if definition.requires_rsa:
            if policy.rsa_minimum_key_size is None:
                reasons.append('RSA is not permitted by SecurityConfig')
            for label, certificate in (
                ('client', client_certificate),
                ('server', server_certificate),
            ):
                public_key = certificate.public_key()
                if not isinstance(public_key, rsa.RSAPublicKey):
                    reasons.append(f'{label} certificate is not RSA')
                elif policy.rsa_minimum_key_size and public_key.key_size < policy.rsa_minimum_key_size:
                    reasons.append(
                        f'{label} RSA key is {public_key.key_size} bits, below the '
                        f'{policy.rsa_minimum_key_size}-bit SecurityConfig minimum'
                    )
        if definition.signature_hash_oid in policy.blocked_signature_oids:
            reasons.append(f'{definition.name} uses a signature hash blocked by SecurityConfig')
        return reasons

    async def _select_security_policy(
        self,
        client_certificate: x509.Certificate,
        server_certificate: x509.Certificate,
    ) -> tuple[type[security_policies.SecurityPolicy], str]:
        """Select the strongest permitted SignAndEncrypt policy; never downgrade silently."""
        security_config, policy = await self._get_cryptographic_policy()
        permitted = [
            name
            for name in (security_config.permitted_opc_ua_security_policies or [])
            if name in OPC_UA_SECURITY_POLICIES
        ]
        if not permitted:
            msg = (
                'No supported OPC UA security policy is permitted by SecurityConfig. '
                f'Configure one of: {", ".join(OPC_UA_SECURITY_POLICIES)}.'
            )
            raise GdsPushError(msg)

        discovery = self._create_insecure_client()
        try:
            endpoints = await discovery.connect_and_get_server_endpoints()
        except Exception as e:
            msg = f'Could not discover the server security policies; refusing to select one blindly: {e}'
            raise GdsPushError(msg) from e
        finally:
            with contextlib.suppress(Exception):
                await discovery.disconnect()

        advertised = {
            policy_name_from_uri(endpoint.SecurityPolicyUri)
            for endpoint in endpoints
            if endpoint.SecurityMode == ua.MessageSecurityMode.SignAndEncrypt
        }
        if not advertised:
            msg = 'The server advertises no SignAndEncrypt endpoint; certificate management requires one.'
            raise GdsPushError(msg)

        rejected: dict[str, list[str]] = {}
        for definition in OPC_UA_SECURITY_POLICY_PREFERENCE:
            if definition.name not in permitted or definition.name not in advertised:
                continue
            reasons = self._policy_incompatibility(
                definition,
                policy,
                client_certificate,
                server_certificate,
            )
            if reasons:
                rejected[definition.name] = reasons
                continue
            if definition.legacy:
                self.logger.warning(
                    'Selecting legacy OPC UA security policy %s because SecurityConfig explicitly permits it',
                    definition.name,
                )
            return self._SECURITY_POLICIES[definition.name], definition.name

        details = [f'permitted={sorted(permitted)}', f'advertised={sorted(advertised)}']
        if rejected:
            details.append(
                'incompatible=' + '; '.join(f'{name}: {", ".join(reasons)}' for name, reasons in rejected.items())
            )
        unsupported_ecc = advertised & UNSUPPORTED_ECC_SECURITY_POLICIES
        if unsupported_ecc:
            details.append(
                'the client library does not implement the advertised ECC policies '
                + ', '.join(sorted(unsupported_ecc))
            )
        msg = (
            'No permitted and compatible SignAndEncrypt OPC UA security policy is available ('
            + '; '.join(details)
            + ').'
        )
        raise GdsPushError(msg)

    async def _create_secure_client(
        self,
        *,
        expected_server_certificate: bytes | None = None,
    ) -> Client:
        """Create OPC UA client with secure connection.

        Certificate credentials are always used for the secure channel. Optional
        OPC username/password credentials are sent only when a username is configured.

        Args:
            expected_server_certificate: Exact DER leaf that the secure channel must
                present. Used after a planned rotation to verify the new identity
                before the local pinned truststore is changed.

        Returns:
            Configured OPC UA client ready to connect.

        Raises:
            GdsPushError: If client creation fails.
        """
        try:
            client_cert_crypto, client_key_pem = await self._get_client_credentials()
            server_cert_der = (
                expected_server_certificate
                if expected_server_certificate is not None
                else await self._get_server_certificate()
            )

            application_uri = self._extract_application_uri(client_cert_crypto)

            server_certificate = x509.load_der_x509_certificate(server_cert_der)
            policy, policy_name = await self._select_security_policy(client_cert_crypto, server_certificate)
            self.logger.info('Setting security policy: %s', policy_name)

            client_cert_chain_pem = await self._build_client_certificate_chain()

            with tempfile.TemporaryDirectory() as temp_dir:
                with tempfile.NamedTemporaryFile(mode='wb', suffix='.pem', dir=temp_dir, delete=False) as f:
                    f.write(client_cert_chain_pem)
                    client_cert_path = f.name

                with tempfile.NamedTemporaryFile(mode='wb', suffix='.pem', dir=temp_dir, delete=False) as f:
                    f.write(client_key_pem)
                    client_key_path = f.name

                with tempfile.NamedTemporaryFile(mode='wb', suffix='.der', dir=temp_dir, delete=False) as f:
                    f.write(server_cert_der)
                    server_cert_path = f.name

                client = Client(self.server_url)
                client.application_uri = application_uri
                client.secure_channel_timeout = getattr(settings, 'GDS_PUSH_CHANNEL_TIMEOUT_MS', 10000)
                client.session_timeout = getattr(settings, 'GDS_PUSH_SESSION_TIMEOUT_MS', 20000)

                await client.set_security(
                    policy,
                    certificate=client_cert_path,
                    private_key=client_key_path,
                    server_certificate=server_cert_path,
                    mode=ua.MessageSecurityMode.SignAndEncrypt,
                )

            if hasattr(self.device, 'opc_ua_gds_push_config'):
                opc_user = self.device.opc_ua_gds_push_config.opc_user
                opc_password = self.device.opc_ua_gds_push_config.opc_password
                if opc_user:
                    client.set_user(opc_user)
                    if opc_password:
                        client.set_password(opc_password)

        except Exception as e:
            msg = f'Failed to create secure client: {e}'
            raise GdsPushError(msg) from e
        else:
            return client

    def _create_insecure_client(self) -> Client:
        """Create OPC UA client without security for discovery.

        Returns:
            Configured OPC UA client.
        """
        client = Client(self.server_url)
        client.application_uri = 'urn:trustpoint:gds-push'
        client.secure_channel_timeout = getattr(settings, 'GDS_PUSH_CHANNEL_TIMEOUT_MS', 10000)
        client.session_timeout = getattr(settings, 'GDS_PUSH_SESSION_TIMEOUT_MS', 20000)
        return client

    async def _log_certificate_mismatch_details(self, client: Client) -> None:  # noqa: C901
        """Log essential information about certificate mismatch.

        Args:
            client: The OPC UA client that failed to connect.
        """
        try:
            expected_cert_der = await self._get_server_certificate()
            expected_cert = x509.load_der_x509_certificate(expected_cert_der)

            if self.server_truststore is None:
                self.logger.error('Server truststore is None')
                return

            self.logger.error(
                'Server certificate mismatch detected! Expected from truststore "%s"',
                self.server_truststore.unique_name,
            )

            self.logger.error(
                'Expected certificate:\n  Subject: %s\n  Issuer: %s\n  Serial: %s\n  SHA256: %s\n  Valid: %s to %s',
                expected_cert.subject.rfc4514_string(),
                expected_cert.issuer.rfc4514_string(),
                hex(expected_cert.serial_number),
                expected_cert.fingerprint(hashes.SHA256()).hex().upper(),
                expected_cert.not_valid_before_utc.isoformat(),
                expected_cert.not_valid_after_utc.isoformat(),
            )

            actual_cert_der = None
            if hasattr(client, 'uaclient') and hasattr(client.uaclient, 'security_policy'):
                security_policy = client.uaclient.security_policy
                for attribute in ('peer_certificate', 'server_certificate'):
                    candidate = getattr(security_policy, attribute, None)
                    if isinstance(candidate, (bytes, bytearray)) and candidate:
                        actual_cert_der = bytes(candidate)
                        break

            if actual_cert_der:
                try:
                    actual_cert = x509.load_der_x509_certificate(actual_cert_der)
                    self.logger.error(
                        'Actual certificate presented by server:\n'
                        '  Subject: %s\n'
                        '  Issuer: %s\n'
                        '  Serial: %s\n'
                        '  SHA256: %s\n'
                        '  Valid: %s to %s',
                        actual_cert.subject.rfc4514_string(),
                        actual_cert.issuer.rfc4514_string(),
                        hex(actual_cert.serial_number),
                        actual_cert.fingerprint(hashes.SHA256()).hex().upper(),
                        actual_cert.not_valid_before_utc.isoformat(),
                        actual_cert.not_valid_after_utc.isoformat(),
                    )

                    if len(expected_cert_der) == len(actual_cert_der):
                        for i, (e_byte, a_byte) in enumerate(zip(expected_cert_der, actual_cert_der, strict=True)):
                            if e_byte != a_byte:
                                self.logger.error(
                                    'Certificates differ at byte %d: expected 0x%02X, got 0x%02X', i, e_byte, a_byte
                                )
                                break
                    else:
                        self.logger.error(
                            'Certificate lengths differ: expected %d bytes, got %d bytes',
                            len(expected_cert_der),
                            len(actual_cert_der),
                        )

                except Exception:
                    self.logger.exception('Could not parse actual server certificate')
            else:
                self.logger.error('No actual certificate captured from server')

        except Exception as log_error:  # noqa: BLE001
            self.logger.warning('Failed to log certificate mismatch details: %s', log_error)

    # ========================================================================
    # Public API - Discovery
    # ========================================================================

    async def discover_server(self) -> tuple[bool, str, dict[str, Any] | None]:
        """Discover OPC UA server information without authentication.

        Returns:
            Tuple of (success: bool, message: str, server_info: dict | None).
        """
        client = None
        try:
            client = self._create_insecure_client()

            server_info = await self._gather_server_info(client)

            if server_info and 'endpoints' in server_info:
                self.logger.info('Server discovery completed successfully')
                self.logger.info('Server name: %s', server_info.get('server_name', 'Unknown'))
                self.logger.info('Found %d endpoints:', len(server_info['endpoints']))

                # Analyze endpoints for logging and message building
                endpoint_analysis = self._analyze_endpoints(server_info['endpoints'])

                for i, endpoint in enumerate(server_info['endpoints'], 1):
                    policy_name = endpoint_analysis['policy_names'][i - 1]
                    self.logger.info(
                        '  Endpoint %d: %s | Security: %s/%s | Server Cert: %s',
                        i,
                        endpoint['url'],
                        policy_name,
                        endpoint['security_mode'].replace('MessageSecurityMode.', ''),
                        'Yes' if endpoint['has_server_cert'] else 'No',
                    )

                if endpoint_analysis['security_policies']:
                    policies_str = ', '.join(sorted(endpoint_analysis['security_policies']))
                    self.logger.info('Available security policies: %s', policies_str)

        except Exception as e:  # noqa: BLE001
            self.logger.warning('Failed to discover server: %s', e)
            return False, f'Discovery failed: {e}', None
        else:
            server_name = server_info.get('server_name', 'Unknown') if server_info else 'Unknown'
            endpoint_count = len(server_info.get('endpoints', [])) if server_info else 0

            # Reuse endpoint analysis if we have server_info
            endpoint_analysis = (
                self._analyze_endpoints(server_info.get('endpoints', []))
                if server_info
                else {
                    'security_policies': set(),
                    'has_secure_endpoints': False,
                    'has_insecure_endpoints': False,
                    'policy_names': [],
                }
            )

            message_parts = [f'Server "{server_name}" discovered with {endpoint_count} endpoint(s)']
            if endpoint_analysis['security_policies']:
                message_parts.append(f'Secure policies: {", ".join(sorted(endpoint_analysis["security_policies"]))}')
            if endpoint_analysis['has_secure_endpoints'] or endpoint_analysis['has_insecure_endpoints']:
                if endpoint_analysis['has_secure_endpoints'] and endpoint_analysis['has_insecure_endpoints']:
                    desc = 'mixed secure/insecure endpoints'
                else:
                    desc = f'{"secure" if endpoint_analysis["has_secure_endpoints"] else "insecure"} endpoints only'
                message_parts.append(f'({desc})')

            success_message = ' | '.join(message_parts)
            return True, success_message, server_info

    def _analyze_endpoints(self, endpoints: list[dict[str, Any]]) -> dict[str, Any]:
        """Analyze endpoints to extract security policies and endpoint types.

        Args:
            endpoints: List of endpoint dictionaries.

        Returns:
            Dictionary with analysis results.
        """
        security_policies = set()
        has_secure_endpoints = False
        has_insecure_endpoints = False
        policy_names = []

        for endpoint in endpoints:
            policy_name = policy_name_from_uri(endpoint['security_policy'])
            policy_names.append(policy_name)

            if policy_name == 'None':
                has_insecure_endpoints = True
            else:
                has_secure_endpoints = True

            if policy_name in OPC_UA_SECURITY_POLICIES:
                security_policies.add(policy_name)

        return {
            'security_policies': security_policies,
            'has_secure_endpoints': has_secure_endpoints,
            'has_insecure_endpoints': has_insecure_endpoints,
            'policy_names': policy_names,
        }

    async def _gather_server_info(self, client: Client) -> dict[str, Any]:
        """Discover endpoints without creating or activating a session.

        Args:
            client: OPC UA discovery client; no session or user credentials required.

        Returns:
            Dictionary with server information.
        """
        server_info: dict[str, Any] = {}

        endpoints = await client.connect_and_get_server_endpoints()
        server_info['endpoints'] = []
        server_info['server_certificate'] = None
        server_info['server_certificate_available'] = False
        for endpoint in endpoints:
            certificate = endpoint.ServerCertificate
            has_certificate = isinstance(certificate, (bytes, bytearray)) and bool(certificate)
            if has_certificate:
                try:
                    certificate = self._first_der_certificate(bytes(certificate))
                except GdsPushError:
                    has_certificate = False
            endpoint_info = {
                'url': endpoint.EndpointUrl,
                'security_policy': endpoint.SecurityPolicyUri,
                'security_mode': str(endpoint.SecurityMode),
                'has_server_cert': has_certificate,
            }
            server_info['endpoints'].append(endpoint_info)
            if has_certificate and not server_info['server_certificate_available']:
                server_info['server_certificate'] = base64.b64encode(certificate).decode('ascii')
                server_info['server_certificate_available'] = True

        server_info['server_name'] = (endpoints[0].Server.ApplicationName.Text or 'Unknown') if endpoints else 'Unknown'

        return server_info

    # ========================================================================
    # Public API - Update TrustList
    # ========================================================================

    def _required_trust_material_present(
        self,
        current_by_group: Mapping[str, ua.TrustListDataType | None],
        desired: ua.TrustListDataType,
    ) -> bool:
        """Return whether every targeted list already contains the required CA/CRL material."""
        if not current_by_group:
            return False
        required = self._trustlist_fingerprints(desired)
        return all(
            current is not None and required.issubset(self._trustlist_fingerprints(current))
            for current in current_by_group.values()
        )

    async def update_trustlist(self) -> tuple[bool, str]:  # noqa: C901, PLR0912, PLR0915
        """Update server trustlist with CA chain and CRLs.

        Implements OPC UA Part 12 Section 7.7.3 UpdateTrustList workflow.

        Returns:
            Tuple of (success: bool, message: str).
        """
        self._apply_changes_attempted = False
        self._certificate_mutation_started = False
        rollover = await self._get_active_rollover()
        client = None
        try:
            trustlist = await self._build_trustlist_for_server()

            client = await self._create_secure_client()

            try:
                async with client:
                    await self._read_server_capabilities(client)
                    self._apply_changes_required = False
                    trustlist_nodes = await self._discover_trustlist_nodes(client)
                    if not trustlist_nodes:
                        return False, 'No TrustList nodes found on server'

                    rejected = await self._read_rejected_certificates(client)
                    if rejected:
                        self.logger.warning(
                            'Server reports %d rejected certificate(s); review them before trusting',
                            len(rejected),
                        )

                    success_count = 0
                    messages = []
                    effective_by_group: dict[str, ua.TrustListDataType] = {}
                    current_by_group: dict[str, ua.TrustListDataType | None] = {}
                    prepared: list[tuple[dict[str, Any], ua.TrustListDataType, str]] = []

                    for node_info in trustlist_nodes:
                        group_name = node_info['group_name']
                        current = await self._read_trustlist(node_info['trustlist_node'])
                        current_by_group[group_name] = current
                        effective = self._effective_trustlist(current, trustlist, group_name)
                        effective_by_group[group_name] = effective
                        prepared.append((node_info, effective, self._trustlist_change_summary(current, effective)))

                    for node_info, effective, summary in prepared:
                        group_name = node_info['group_name']
                        success = await self._write_trustlist(node_info['trustlist_node'], effective, defer_apply=True)

                        if success:
                            success_count += 1
                            messages.append(f'✓ {group_name} ({summary})')
                        else:
                            reason = f': {self._last_trustlist_error}' if self._last_trustlist_error else ''
                            messages.append(f'✗ {group_name}{reason}')

                    if success_count == len(trustlist_nodes) and self._apply_changes_required:
                        await self._apply_changes(client)
                    elif success_count != len(trustlist_nodes):
                        await self._cancel_changes(client)

            except Exception:
                app_uri = 'unknown'
                with contextlib.suppress(Exception):
                    if self.domain_credential and self.domain_credential.credential.certificate:
                        cert = self.domain_credential.credential.certificate.get_certificate_serializer().as_crypto()
                        app_uri = self._extract_application_uri(cert)

                self.logger.exception(
                    'Connection failed.\n'
                    'Common causes:\n'
                    '  - Server does not trust the client certificate CA chain\n'
                    '  - Application URI mismatch between certificate and server expectation\n'
                    '  - Server certificate has changed (update truststore)\n'
                    '  - Wrong security policy or mode\n'
                    '  - Server not configured for GDS Push\n'
                    '\n'
                    'Server-side checks needed:\n'
                    '  1. Verify ALL CA certificates from the chain are in server trust store\n'
                    '  2. Check server logs for specific rejection reason\n'
                    '  3. Verify Application URI "%s" is allowed by server\n'
                    '  4. Ensure server accepts Basic256Sha256 security policy\n'
                    '  5. Check if server requires the client cert to be pre-registered',
                    app_uri,
                )
                raise

            if success_count == len(trustlist_nodes):
                rejected_note = f'; {len(rejected)} rejected certificate(s) on server' if rejected else ''
                verified, verification_error = await self._verify_server_connection()
                verification_note = (
                    '; reconnect verified' if verified else f'; reconnect verification failed: {verification_error}'
                )
                trustlist_verified, trustlist_error = await self._verify_trustlist_deployment(effective_by_group)
                state_note = ''
                if verified and trustlist_verified:
                    if rollover is not None:
                        await self._record_rollover_trustlist_deployment(rollover, effective_by_group)
                    state_by_group = self._compute_managed_state(
                        current_by_group,
                        dict.fromkeys(effective_by_group, trustlist),
                        adopt_all=self._trustlist_mode() == 'authoritative',
                    )
                    await self._record_managed_trustlist_state(state_by_group)
                    state_note = '; trust lists verified'
                else:
                    state_note = f'; trust list verification failed: {trustlist_error or verification_error}'
                    self.logger.warning(
                        'Trust list verification failed for device %s: %s', self.device.pk, trustlist_error
                    )
                fully_verified = verified and trustlist_verified
                outcome = 'Successfully updated' if fully_verified else 'Applied with unverified state'
                msg = (
                    f'{outcome} {success_count}/{len(trustlist_nodes)} trustlist(s): '
                    f'{", ".join(messages)}{rejected_note}{verification_note}{state_note}'
                )
                return fully_verified, msg

            msg = (
                f'Failed to update {len(trustlist_nodes) - success_count}/{len(trustlist_nodes)} '
                f'trustlist(s): {", ".join(messages)}'
            )
            return False, msg

        except Exception as e:
            self.logger.exception('Failed to update trustlist')
            return False, self._status_error(e, 'Trustlist update')
        else:
            return False, 'Failed to update any trustlist'

    @staticmethod
    def _node_id_int(node_id: Any) -> int | None:
        """Return the numeric identifier of a namespace-0 NodeId, or None for anything else."""
        if isinstance(node_id, ua.NodeId) and node_id.NamespaceIndex == 0 and isinstance(node_id.Identifier, int):
            return node_id.Identifier
        return None

    def _is_application_group(
        self,
        group_name: str,
        purpose: ua.NodeId | None,
        certificate_types: list[ua.NodeId],
    ) -> bool:
        """Decide from Purpose/CertificateTypes whether a group holds application certificates."""
        purpose_id = self._node_id_int(purpose)
        if purpose_id in CertificateTypes.APPLICATION_TYPE_IDS:
            return True
        if purpose_id in CertificateTypes.NON_APPLICATION_PURPOSE_IDS:
            return False

        type_ids = {type_id for node_id in certificate_types if (type_id := self._node_id_int(node_id)) is not None}
        if type_ids:
            return bool(type_ids & CertificateTypes.APPLICATION_TYPE_IDS)

        # Some servers expose neither property value. Keep targeting custom groups, but never
        # the well-known HTTPS/TLS/UserToken groups.
        name = group_name.lower()
        return not any(marker in name for marker in ('https', 'tls', 'usertoken'))

    def _is_certificate_type_permitted(self, type_id: int, security_config: SecurityConfig) -> bool:
        """Return whether SecurityConfig permits a certificate type's key family and curve."""
        if type_id in CertificateTypes.NON_APPLICATION_PURPOSE_IDS:
            return True
        rsa_permitted = security_config.rsa_minimum_key_size is not None
        if type_id in {
            CertificateTypes.RSA_MIN_APPLICATION_CERTIFICATE.Identifier,
            CertificateTypes.RSA_SHA256_APPLICATION_CERTIFICATE.Identifier,
        }:
            return rsa_permitted
        if type_id == CertificateTypes.APPLICATION_CERTIFICATE.Identifier:
            return rsa_permitted or self._select_permitted_ecc_curve(security_config) is not None
        curve = CertificateTypes.ECC_TYPE_CURVES.get(type_id)
        if curve is None:
            return False
        return curve.dotted_string not in (security_config.not_permitted_ecc_curve_oids or [])

    def _permitted_ecc_curve(
        self,
        type_id: int,
        security_config: SecurityConfig,
    ) -> NamedCurve | None:
        """Return the curve for an ECC certificate type when SecurityConfig permits it."""
        curve = CertificateTypes.ECC_TYPE_CURVES.get(type_id)
        if curve is None:
            return None
        if curve.dotted_string in (security_config.not_permitted_ecc_curve_oids or []):
            return None
        return curve

    def _select_permitted_ecc_curve(self, security_config: SecurityConfig) -> NamedCurve | None:
        """Pick the strongest ECC curve permitted by SecurityConfig."""
        blocked = set(security_config.not_permitted_ecc_curve_oids or [])
        for curve in (
            NamedCurve.SECP384R1,
            NamedCurve.SECP256R1,
            NamedCurve.BRAINPOOLP384R1,
            NamedCurve.BRAINPOOLP256R1,
        ):
            if curve.dotted_string not in blocked:
                return curve
        return None

    def _select_application_certificate_type(
        self,
        certificate_types: list[ua.NodeId],
        security_config: SecurityConfig,
    ) -> ua.NodeId | None:
        """Pick the strongest application CertificateType permitted by SecurityConfig."""
        available = {type_id for node_id in certificate_types if (type_id := self._node_id_int(node_id)) is not None}
        if not available:
            return CertificateTypes.APPLICATION_CERTIFICATE
        for preferred_type_id in CertificateTypes.PREFERRED_APPLICATION_TYPE_IDS:
            if preferred_type_id in available and self._is_certificate_type_permitted(
                preferred_type_id, security_config
            ):
                return ua.NodeId.from_string(f'ns=0;i={preferred_type_id}')
        return None

    @classmethod
    def certificate_type_name(cls, type_id: int) -> str:
        """Return a readable name for a certificate type identifier."""
        return CertificateTypes.TYPE_NAMES.get(type_id, f'CertificateType {type_id}')

    @classmethod
    def default_profile_for_type_id(cls, type_id: int) -> str | None:
        """Return the default Trustpoint profile name for an OPC UA certificate type."""
        return CertificateTypes.DEFAULT_PROFILE_BY_TYPE_ID.get(type_id)

    @staticmethod
    def is_opcua_application_type(type_id: int) -> bool:
        """Return whether the certificate type belongs to the OPC UA application identity slot."""
        return type_id in CertificateTypes.APPLICATION_TYPE_IDS

    @staticmethod
    def _profile_eku_usages(profile: Any) -> set[str]:
        """Extract extended-key-usage names from a certificate profile."""
        try:
            profile_json = profile.profile if hasattr(profile, 'profile') else profile
            extensions = profile_json.get('ext', profile_json.get('extensions', {})) or {}
            extended = extensions.get('extended_key_usage', {}) or {}
            usages = extended.get('usages', []) if isinstance(extended, dict) else []
            if isinstance(usages, dict):
                usages = usages.get('value', [])
            return {str(usage).lower() for usage in usages or []}
        except (AttributeError, TypeError, ValueError):
            return set()

    def validate_profile_for_certificate_type(self, profile: Any, type_id: int) -> None:
        """Reject a profile that is clearly incompatible with the selected OPC UA certificate type."""
        usages = self._profile_eku_usages(profile)
        required: set[str] = set()
        if type_id in CertificateTypes.TLS_SERVER_TYPE_IDS:
            required = {'server_auth'}
        elif type_id in CertificateTypes.TLS_CLIENT_TYPE_IDS:
            required = {'client_auth'}
        elif type_id in CertificateTypes.APPLICATION_TYPE_IDS:
            required = {'server_auth'}
        if required and not required.issubset(usages):
            name = getattr(profile, 'unique_name', str(profile))
            msg = (
                f'Certificate profile "{name}" is not compatible with certificate type '
                f'"{self.certificate_type_name(type_id)}": missing {", ".join(sorted(required))}.'
            )
            raise GdsPushError(msg)

    def validate_csr_key_for_certificate_type(self, csr: x509.CertificateSigningRequest, type_id: int) -> None:
        """Reject a CSR key family that cannot satisfy the selected certificate type."""
        public_key = csr.public_key()
        if type_id in {
            CertificateTypes.RSA_MIN_APPLICATION_CERTIFICATE.Identifier,
            CertificateTypes.RSA_SHA256_APPLICATION_CERTIFICATE.Identifier,
        } and not isinstance(public_key, rsa.RSAPublicKey):
            msg = f'Certificate type {self.certificate_type_name(type_id)} requires an RSA key.'
            self._raise_gds_push_error(msg)
        if type_id in CertificateTypes.ECC_TYPE_CURVES and not isinstance(public_key, ec.EllipticCurvePublicKey):
            msg = f'Certificate type {self.certificate_type_name(type_id)} requires an ECC key.'
            self._raise_gds_push_error(msg)

    async def _read_group_properties(self, group_node: Node) -> tuple[ua.NodeId | None, list[ua.NodeId]]:
        """Read the optional Purpose and the mandatory CertificateTypes properties."""
        purpose: ua.NodeId | None = None
        certificate_types: list[ua.NodeId] = []

        try:
            value = await (await group_node.get_child('Purpose')).read_value()
        except Exception:  # noqa: BLE001
            self.logger.debug('Certificate group has no readable Purpose')
        else:
            if isinstance(value, ua.NodeId):
                purpose = value

        try:
            value = await (await group_node.get_child('CertificateTypes')).read_value()
        except Exception:  # noqa: BLE001
            self.logger.debug('Certificate group has no readable CertificateTypes')
        else:
            if isinstance(value, (list, tuple)):
                certificate_types = [node_id for node_id in value if isinstance(node_id, ua.NodeId)]
            elif isinstance(value, ua.NodeId):
                certificate_types = [value]

        return purpose, certificate_types

    async def _discover_trustlist_nodes(self, client: Client, *, application_only: bool = True) -> list[dict[str, Any]]:
        """Discover TrustLists of certificate groups on the server."""
        trustlist_nodes = []

        for group in await self._discover_certificate_groups(client, application_only=application_only):
            try:
                trustlist_node = await group['group_node'].get_child('TrustList')
            except Exception as e:  # noqa: BLE001
                self.logger.warning('Failed to get TrustList for group %s: %s', group['name'], e)
                continue

            trustlist_nodes.append(
                {
                    'group_name': group['name'],
                    'group_node': group['group_node'],
                    'trustlist_node': trustlist_node,
                    'is_application': bool(group.get('is_application')),
                }
            )

        return trustlist_nodes

    _STATUS_HINTS: ClassVar[dict[int, str]] = {
        StatusCodes.BadUserAccessDenied: 'the identity lacks the required SecurityAdmin/certificate-management role',
        StatusCodes.BadIdentityTokenInvalid: 'the configured OPC UA user token is invalid',
        StatusCodes.BadIdentityTokenRejected: 'the server rejected the configured OPC UA user token',
        StatusCodes.BadUserSignatureInvalid: (
            'the client certificate signature was rejected; check the key match and clock'
        ),
        StatusCodes.BadSecurityPolicyRejected: 'the server rejected the negotiated security policy',
        StatusCodes.BadSecurityModeInsufficient: 'the channel is not encrypted/authenticated; use SignAndEncrypt',
        StatusCodes.BadCertificateUntrusted: 'the server does not trust the client certificate chain',
        StatusCodes.BadCertificateInvalid: 'the server rejected the certificate as invalid',
        StatusCodes.BadCertificateRevocationUnknown: 'the server cannot determine revocation; provide the CRL',
        StatusCodes.BadCertificateHostNameInvalid: 'the certificate lacks the host name/IP used to connect',
        StatusCodes.BadCertificateUriInvalid: 'the certificate ApplicationUri does not match the server',
        StatusCodes.BadCertificateUseNotAllowed: 'the certificate key usage/extended key usage is not suitable',
        StatusCodes.BadApplicationSignatureInvalid: 'the application signature or certificate chain was rejected',
        StatusCodes.BadSecurityChecksFailed: (
            'the certificate failed the server security checks (check clock skew, signature chain, '
            'issuer trust and ApplicationUri)'
        ),
        StatusCodes.BadNotSupported: 'the server does not support this key format or operation',
        StatusCodes.BadInvalidArgument: 'check the certificate group/type and request parameters',
        StatusCodes.BadCertificatePolicyCheckFailed: (
            'the server rejected the certificate against its configured key/signature policy'
        ),
        StatusCodes.BadTransactionPending: 'another session has an open transaction; retry later',
    }

    @classmethod
    def _status_error(cls, error: Exception, action: str) -> str:
        """Render an OPC UA status code with an actionable hint."""
        code = getattr(error, 'code', None)
        if code is None:
            return f'{action} failed: {error}'
        name, _doc = get_name_and_doc(code)
        hint = cls._STATUS_HINTS.get(code)
        hint_text = f' - {hint}' if hint else ''
        return f'{action} failed: {name} (0x{code:08X}){hint_text}: {error}'

    @staticmethod
    def _is_server_halted(error: Exception) -> bool:
        """Return True for the expected ApplyChanges response when the server restarts."""
        return getattr(error, 'code', None) == StatusCodes.BadServerHalted or 'BadServerHalted' in str(error)

    @staticmethod
    def _merge_byte_lists(existing: list[bytes], incoming: list[bytes]) -> list[bytes]:
        """Append incoming entries that are not already present, preserving order."""
        merged = list(existing)
        seen = set(merged)
        for item in incoming:
            if item not in seen:
                seen.add(item)
                merged.append(item)
        return merged

    @staticmethod
    def _crl_issuer_key(crl_der: bytes) -> tuple[bytes, bytes] | None:
        """Identify the issuing key of a CRL, using AKI when present.

        Two CAs can share a subject DN during rollover. Including the Authority
        Key Identifier keeps their CRLs distinct instead of collapsing them by
        name alone.
        """
        try:
            crl = x509.load_der_x509_crl(crl_der)
            issuer = crl.issuer.public_bytes()
            try:
                aki = crl.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
                key_identifier = aki.key_identifier or b''
            except x509.ExtensionNotFound:
                key_identifier = b''
            return issuer, key_identifier  # noqa: TRY300
        except Exception:  # noqa: BLE001
            return None

    @staticmethod
    def _crl_number(crl_der: bytes) -> int | None:
        """Return a CRL number when it is present."""
        try:
            crl = x509.load_der_x509_crl(crl_der)
            return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        except Exception:  # noqa: BLE001
            return None

    def _merge_crls(self, existing: list[bytes], incoming: list[bytes]) -> list[bytes]:
        """Merge CRLs by issuing key and never replace a newer CRL with an older one."""
        incoming_keys = {key for crl in incoming if (key := self._crl_issuer_key(crl)) is not None}
        incoming_numbers: dict[tuple[bytes, bytes], int | None] = {}
        for crl in incoming:
            key = self._crl_issuer_key(crl)
            if key is None:
                continue
            number = self._crl_number(crl)
            previous = incoming_numbers.get(key)
            if previous is None or (number is not None and number > previous):
                incoming_numbers[key] = number

        kept = []
        for crl in existing:
            key = self._crl_issuer_key(crl)
            if key not in incoming_keys:
                kept.append(crl)
                continue
            existing_number = self._crl_number(crl)
            incoming_number = incoming_numbers.get(key)
            if existing_number is not None and (incoming_number is None or existing_number > incoming_number):
                kept.append(crl)

        filtered_incoming = []
        for crl in incoming:
            key = self._crl_issuer_key(crl)
            number = self._crl_number(crl)
            newer_existing = next(
                (
                    existing_number
                    for existing_crl in existing
                    if self._crl_issuer_key(existing_crl) == key
                    and (existing_number := self._crl_number(existing_crl)) is not None
                    and (number is None or existing_number > number)
                ),
                None,
            )
            if newer_existing is None:
                filtered_incoming.append(crl)
        return self._merge_byte_lists(kept, filtered_incoming)

    def _merge_trustlists(
        self,
        current: ua.TrustListDataType,
        new: ua.TrustListDataType,
    ) -> ua.TrustListDataType:
        """Merge server-side trust entries with the Trustpoint-managed list."""
        merged = ua.TrustListDataType()
        merged.SpecifiedLists = int(ua.TrustListMasks.All)
        merged.TrustedCertificates = self._merge_byte_lists(
            current.TrustedCertificates or [], new.TrustedCertificates or []
        )
        merged.TrustedCrls = self._merge_crls(current.TrustedCrls or [], new.TrustedCrls or [])

        trusted = set(merged.TrustedCertificates)
        merged.IssuerCertificates = [
            cert
            for cert in self._merge_byte_lists(current.IssuerCertificates or [], new.IssuerCertificates or [])
            if cert not in trusted
        ]
        merged.IssuerCrls = self._merge_crls(current.IssuerCrls or [], new.IssuerCrls or [])
        return merged

    def _validate_trustlist_limits(self, trustlist: ua.TrustListDataType, serialized_size: int = 0) -> None:
        """Reject a trust list that exceeds configured or server-advertised limits."""
        device = getattr(self, 'device', None)
        config = getattr(device, 'opc_ua_gds_push_config', None) if device is not None else None
        max_entries = getattr(config, 'opc_gds_push_max_trustlist_entries', 0) or 0
        max_element_size = getattr(config, 'opc_gds_push_max_trustlist_element_size', 0) or 0
        capabilities = getattr(self, '_capabilities', {}) or {}
        max_total_size = capabilities.get('MaxTrustListSize', 0) or 0
        if not max_entries and not max_element_size and not max_total_size:
            return

        # Count unique DER objects: a certificate shared between lists consumes one slot.
        entries = {
            *trustlist.TrustedCertificates,
            *trustlist.TrustedCrls,
            *trustlist.IssuerCertificates,
            *trustlist.IssuerCrls,
        }
        if max_entries and len(entries) > max_entries:
            msg = (
                f'TrustList has {len(entries)} unique entries, exceeding the device limit of {max_entries}. '
                'Reduce the CA chain/CRLs or configure a device with more capacity.'
            )
            self._raise_gds_push_error(msg)

        if max_element_size:
            oversized = next((entry for entry in entries if len(entry) > max_element_size), None)
            if oversized is not None:
                msg = (
                    f'TrustList entry of {len(oversized)} bytes exceeds the device element limit '
                    f'of {max_element_size} bytes.'
                )
                self._raise_gds_push_error(msg)

        if max_total_size and serialized_size > max_total_size:
            msg = (
                f'TrustList is {serialized_size} bytes, exceeding the server MaxTrustListSize '
                f'of {max_total_size} bytes.'
            )
            self._raise_gds_push_error(msg)

    @staticmethod
    def _is_file_api_retryable(error: Exception) -> bool:
        """Return whether a TrustList file operation is worth retrying after a short backoff."""
        retryable = ('BadInvalidState', 'BadBusy', 'BadTimeout', 'BadTransactionPending', 'BadCommunicationError')
        return any(name in str(error) for name in retryable)

    async def _read_trustlist(self, trustlist_node: Node) -> ua.TrustListDataType:  # noqa: C901
        """Read the server's current TrustList or raise when it cannot be read."""
        max_bytes = int((getattr(self, '_capabilities', {}) or {}).get('MaxTrustListSize') or 0)
        max_bytes = max_bytes or self._MAX_TRUSTLIST_READ_BYTES

        for attempt in range(3):
            file_handle = None
            try:
                open_method = await trustlist_node.get_child('Open')
                mode = ua.Variant(int(ua.OpenFileMode.Read), ua.VariantType.Byte)
                file_handle = await trustlist_node.call_method(open_method.nodeid, mode)

                read_method = await trustlist_node.get_child('Read')
                chunks = []
                total = 0
                read_size = self._effective_chunk_size(8192)
                while True:
                    chunk = await trustlist_node.call_method(
                        read_method.nodeid,
                        ua.Variant(file_handle, ua.VariantType.UInt32),
                        ua.Variant(read_size, ua.VariantType.Int32),
                    )
                    if not chunk:
                        break
                    data = bytes(chunk)
                    total += len(data)
                    if total > max_bytes:
                        msg = f'TrustList read exceeded the {max_bytes}-byte limit; refusing to continue.'
                        self._raise_gds_push_error(msg)
                    chunks.append(data)

                if not chunks:
                    # Authoritative mode replaces the list, so an empty current list is harmless.
                    if self._trustlist_mode() == 'authoritative':
                        return ua.TrustListDataType()
                    msg = 'Could not read the current TrustList: the server returned no data.'
                    self._raise_gds_push_error(msg)
                return struct_from_binary(ua.TrustListDataType, io.BytesIO(b''.join(chunks)))
            except GdsPushError:
                raise
            except Exception as e:
                if attempt < 2 and self._is_file_api_retryable(e):  # noqa: PLR2004
                    self.logger.warning('TrustList read busy (attempt %d/3); backing off: %s', attempt + 1, e)
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                msg = f'Could not read the current TrustList: {e}'
                raise GdsPushError(msg) from e
            finally:
                if file_handle is not None:
                    with contextlib.suppress(Exception):
                        close_method = await trustlist_node.get_child('Close')
                        await trustlist_node.call_method(
                            close_method.nodeid,
                            ua.Variant(file_handle, ua.VariantType.UInt32),
                        )
        msg = 'Could not read the current TrustList after 3 attempts.'
        raise GdsPushError(msg)

    async def verify_connection(self) -> tuple[bool, str]:
        """Public reconnect check used to validate a replacement client identity."""
        return await self._verify_server_connection()

    async def _verification_certificates(self, issued_certificates: list[bytes]) -> list[bytes]:
        """Return issued leaves first, followed by existing non-CA pinned leaves."""
        candidates = list(issued_certificates)
        try:
            trusted = await self._load_server_truststore_certificates()
        except GdsPushError:
            return candidates
        for certificate in trusted:
            if self._is_ca_certificate(certificate):
                continue
            certificate_der = certificate.public_bytes(serialization.Encoding.DER)
            if certificate_der not in candidates:
                candidates.append(certificate_der)
        return candidates

    async def _verify_server_connection(
        self,
        expected_server_certificate: bytes | None = None,
    ) -> tuple[bool, str]:
        """Reconnect and verify the presented identity, optionally against an exact leaf."""
        try:
            client = await self._create_secure_client(
                expected_server_certificate=expected_server_certificate,
            )
            async with client:
                pass
        except Exception as e:  # noqa: BLE001
            return False, str(e)
        return True, ''

    async def _read_server_capabilities(self, client: Client) -> dict[str, Any]:
        """Read the ServerConfiguration capabilities relevant to push management."""
        capabilities: dict[str, Any] = {}
        try:
            server_node = client.get_node('ns=0;i=2253')
            server_config = await server_node.get_child('ServerConfiguration')
        except Exception as e:  # noqa: BLE001
            self.logger.debug('Could not browse ServerConfiguration: %s', e)
            self._capabilities = capabilities
            return capabilities

        for name in (
            'MaxTrustListSize',
            'SupportedPrivateKeyFormats',
            'SupportsTransactions',
            'InApplicationSetup',
            'HasSecureElement',
            'ServerCapabilities',
        ):
            try:
                value = await (await server_config.get_child(name)).read_value()
            except Exception as e:  # noqa: BLE001
                self.logger.debug('ServerConfiguration.%s unavailable: %s', name, e)
                continue
            capabilities[name] = value

        try:
            capabilities['MaxByteStringLength'] = await client.get_node('ns=0;i=12911').read_value()
        except Exception as e:  # noqa: BLE001
            self.logger.debug('Server MaxByteStringLength unavailable: %s', e)

        self._capabilities = capabilities
        if capabilities:
            self.logger.info('Server capabilities: %s', capabilities)
        if capabilities.get('InApplicationSetup'):
            self.logger.warning(
                'Server reports InApplicationSetup=true; it may trust clients more permissively until setup completes'
            )
        if capabilities.get('HasSecureElement'):
            self.logger.info('Server uses a secure element or hardware-backed private keys')
        return capabilities

    async def _read_group_certificates(
        self, client: Client, certificate_group_id: ua.NodeId, configuration_node: Any = None
    ) -> dict[ua.NodeId, bytes] | None:
        """Return the currently assigned certificates of a group (type -> DER).

        ``None`` means the inventory is unknown (for example an older server
        without the optional ``GetCertificates`` Method); an empty mapping means
        the group is known to have no assigned certificate.
        """
        try:
            if configuration_node is None:
                server_node = client.get_node('ns=0;i=2253')
                server_config = await server_node.get_child('ServerConfiguration')
            else:
                server_config = configuration_node
            method = await server_config.get_child('GetCertificates')
            result = await server_config.call_method(method.nodeid, certificate_group_id)
        except Exception as e:
            code = getattr(e, 'code', None)
            if code in (
                StatusCodes.BadUserAccessDenied,
                StatusCodes.BadSecurityModeInsufficient,
                StatusCodes.BadSecurityChecksFailed,
            ):
                raise GdsPushError(self._status_error(e, 'GetCertificates')) from e
            self.logger.debug('GetCertificates unavailable for %s: %s', certificate_group_id, e)
            return None

        if not isinstance(result, (list, tuple)) or len(result) < 2:  # noqa: PLR2004
            return None
        type_ids, certificates = result[0], result[1]
        if not isinstance(type_ids, (list, tuple)) or not isinstance(certificates, (list, tuple)):
            return None
        return {
            type_id: bytes(certificate)
            for type_id, certificate in zip(type_ids, certificates, strict=False)
            if isinstance(type_id, ua.NodeId) and isinstance(certificate, (bytes, bytearray))
        }

    @staticmethod
    def _client_peer_certificate(client: Client) -> bytes | None:
        """Return the authenticated endpoint certificate of a connected client, if exposed."""
        policy = getattr(getattr(client, 'uaclient', None), 'security_policy', None)
        certificate = getattr(policy, 'peer_certificate', None)
        if isinstance(certificate, (bytes, bytearray)) and certificate:
            return bytes(certificate)
        return None

    async def _read_rejected_certificates(self, client: Client) -> list[bytes]:
        """Read the server's rejected-certificate list, if available."""
        try:
            server_node = client.get_node('ns=0;i=2253')
            server_config = await server_node.get_child('ServerConfiguration')
            method = await server_config.get_child('GetRejectedList')
            result = await server_config.call_method(method.nodeid)
        except Exception as e:  # noqa: BLE001
            self.logger.debug('GetRejectedList unavailable: %s', e)
            return []
        if not isinstance(result, (list, tuple)):
            return []
        return [bytes(cert) for cert in result if isinstance(cert, (bytes, bytearray))]

    def _supports_transactions(self) -> bool:
        """Return whether the server supports the Part 12 §7.10.2 transaction lifecycle.

        Part 12 §7.10.3: when ``SupportsTransactions`` is FALSE or absent the server
        does not provide rollback, but it may still defer modifications until
        ``ApplyChanges``. Transaction support therefore never decides whether
        ``ApplyChanges`` must be called.
        """
        return bool((getattr(self, '_capabilities', {}) or {}).get('SupportsTransactions', False))

    async def _cancel_changes(self, client: Client) -> None:
        """Discard pending changes when the server supports rollback."""
        if not self._supports_transactions():
            self.logger.info(
                'Server does not support transactions; earlier writes cannot be rolled back by CancelChanges'
            )
            return
        try:
            server_node = client.get_node('ns=0;i=2253')
            server_config = await server_node.get_child('ServerConfiguration')
            method = await server_config.get_child('CancelChanges')
            await server_config.call_method(method.nodeid)
        except Exception as e:  # noqa: BLE001
            self.logger.debug('Could not cancel pending changes: %s', e)

    async def _read_transaction_diagnostics(self, client: Client) -> str:
        """Format the server's TransactionDiagnostics for error reporting."""
        try:
            server_node = client.get_node('ns=0;i=2253')
            server_config = await server_node.get_child('ServerConfiguration')
            diagnostics = await server_config.get_child('TransactionDiagnostics')
            parts = []
            for name in (
                'Result',
                'StartTime',
                'EndTime',
                'AffectedTrustLists',
                'AffectedCertificateGroups',
                'Errors',
            ):
                try:
                    value = await (await diagnostics.get_child(name)).read_value()
                except Exception as e:  # noqa: BLE001
                    self.logger.debug('TransactionDiagnostics.%s unavailable: %s', name, e)
                    continue
                parts.append(f'{name}={value!r}')
            return ', '.join(parts)
        except Exception as e:  # noqa: BLE001
            self.logger.debug('TransactionDiagnostics unavailable: %s', e)
            return ''

    async def _apply_changes(self, client: Client) -> None:
        """Apply the pending changes once for the current workflow.

        ``ApplyChanges`` is required whenever a modifying method returned
        ``ApplyChangesRequired=TRUE``, including on servers that do not support
        the full transaction lifecycle (Part 12 §7.7.2 and §7.10.3).
        """
        server_node = client.get_node('ns=0;i=2253')
        server_config = await server_node.get_child('ServerConfiguration')
        method = await server_config.get_child('ApplyChanges')
        self._apply_changes_attempted = True
        try:
            await server_config.call_method(method.nodeid)
        except Exception as e:
            if self._is_server_halted(e):
                self.logger.info('Server halted to apply changes; reconnect required')
                return
            if getattr(e, 'code', None) == StatusCodes.BadNothingToDo:
                self.logger.info('ApplyChanges found no pending changes')
                return
            diagnostics = await self._read_transaction_diagnostics(client)
            message = f'ApplyChanges failed: {e}'
            if diagnostics:
                message = f'{message}; transaction diagnostics: {diagnostics}'
            raise GdsPushError(message) from e

    def _effective_chunk_size(self, requested: int) -> int:
        """Clamp the write block size to the server's MaxByteStringLength."""
        limit = (getattr(self, '_capabilities', {}) or {}).get('MaxByteStringLength', 0) or 0
        if limit > 0:
            return max(1, min(requested, int(limit)))
        return requested

    @staticmethod
    def _trustlist_fingerprints(trustlist: ua.TrustListDataType) -> set[str]:
        """Return SHA-256 fingerprints for every element in a trust list."""
        return {
            hashlib.sha256(der).hexdigest()
            for attribute in ('TrustedCertificates', 'TrustedCrls', 'IssuerCertificates', 'IssuerCrls')
            for der in (getattr(trustlist, attribute, None) or [])
        }

    _TRUSTLIST_ATTRIBUTES: ClassVar[tuple[str, ...]] = (
        'TrustedCertificates',
        'TrustedCrls',
        'IssuerCertificates',
        'IssuerCrls',
    )

    _MAX_TRUSTLIST_READ_BYTES: ClassVar[int] = 8 * 1024 * 1024

    def _managed_state_for_group(self, group_name: str) -> dict[str, set[str]]:
        """Return the previously deployed managed fingerprints for one certificate group."""
        device = getattr(self, 'device', None)
        config = getattr(device, 'opc_ua_gds_push_config', None)
        state = getattr(config, 'opc_gds_push_managed_trustlist_state', None) or {}
        if not isinstance(state, dict):
            return {}
        group_state = state.get(group_name)
        if not isinstance(group_state, dict):
            return {}
        return {attribute: set(group_state.get(attribute) or []) for attribute in self._TRUSTLIST_ATTRIBUTES}

    def _prune_stale_managed_entries(
        self,
        current: ua.TrustListDataType,
        desired: ua.TrustListDataType,
        group_name: str,
    ) -> ua.TrustListDataType:
        """Remove previously managed entries that are no longer in the desired list."""
        owned = self._managed_state_for_group(group_name)
        if not any(owned.values()):
            return current

        pruned = ua.TrustListDataType()
        pruned.SpecifiedLists = current.SpecifiedLists
        for attribute in self._TRUSTLIST_ATTRIBUTES:
            desired_fingerprints = {
                hashlib.sha256(der).hexdigest() for der in (getattr(desired, attribute, None) or [])
            }
            stale = owned.get(attribute, set()) - desired_fingerprints
            setattr(
                pruned,
                attribute,
                [
                    der
                    for der in (getattr(current, attribute, None) or [])
                    if hashlib.sha256(der).hexdigest() not in stale
                ],
            )
        return pruned

    def _trustlist_mode(self) -> str:
        """Return the configured TrustList management mode."""
        device = getattr(self, 'device', None)
        config = getattr(device, 'opc_ua_gds_push_config', None)
        return getattr(config, 'opc_gds_push_trustlist_mode', None) or 'managed'

    def _effective_trustlist(
        self,
        current: ua.TrustListDataType | None,
        desired: ua.TrustListDataType,
        group_name: str,
    ) -> ua.TrustListDataType:
        """Build the deployed list for the selected mode and group."""
        if self._trustlist_mode() == 'authoritative':
            return desired
        if current is None:
            msg = (
                'The current TrustList could not be read; refusing to replace it in managed mode. '
                'Retry, or switch the device to authoritative mode explicitly.'
            )
            raise GdsPushError(msg)
        return self._merge_trustlists(
            self._prune_stale_managed_entries(current, desired, group_name),
            desired,
        )

    @staticmethod
    def _trustlists_equal(current: ua.TrustListDataType | None, desired: ua.TrustListDataType) -> bool:
        """Compare trust lists as sets, ignoring entry order."""
        if current is None:
            return False
        if int(getattr(current, 'SpecifiedLists', 0)) != int(getattr(desired, 'SpecifiedLists', 0)):
            return False
        return all(
            set(getattr(current, attribute, None) or []) == set(getattr(desired, attribute, None) or [])
            for attribute in ('TrustedCertificates', 'TrustedCrls', 'IssuerCertificates', 'IssuerCrls')
        )

    def _compute_managed_state(
        self,
        current_by_group: dict[str, ua.TrustListDataType | None],
        desired_by_group: dict[str, ua.TrustListDataType],
        *,
        adopt_all: bool,
    ) -> dict[str, dict[str, list[str]]]:
        """Compute ownership without claiming entries that pre-existed unless authoritative adopt-all applies."""
        state: dict[str, dict[str, list[str]]] = {}
        for group_name, desired in desired_by_group.items():
            current = current_by_group.get(group_name)
            previous = self._managed_state_for_group(group_name)
            group_state: dict[str, list[str]] = {}
            for attribute in self._TRUSTLIST_ATTRIBUTES:
                desired_fps = {hashlib.sha256(der).hexdigest() for der in (getattr(desired, attribute, None) or [])}
                if adopt_all:
                    owned = desired_fps
                else:
                    current_fps = {
                        hashlib.sha256(der).hexdigest()
                        for der in (getattr(current, attribute, None) or [])
                        if current is not None
                    }
                    # Retain earlier ownership and claim only newly added desired entries.
                    owned = (previous.get(attribute, set()) & desired_fps) | (desired_fps - current_fps)
                group_state[attribute] = sorted(owned)
            state[group_name] = group_state
        return state

    async def _refresh_managed_state(self) -> None:
        """Refresh the cached ownership state before computing a new snapshot."""
        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        if config is None:
            return
        await sync_to_async(config.refresh_from_db)(fields=['opc_gds_push_managed_trustlist_state'])

    async def _record_managed_trustlist_state(
        self,
        state_by_group: dict[str, dict[str, list[str]]],
    ) -> None:
        """Merge per-group ownership into the stored state after deployment is verified."""
        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        if config is None or not state_by_group:
            return

        def merge_state() -> None:
            with transaction.atomic():
                current = type(config).objects.select_for_update().filter(pk=config.pk).first()
                if current is None:
                    return
                merged = dict(current.opc_gds_push_managed_trustlist_state or {})
                merged.update(state_by_group)
                type(config).objects.filter(pk=config.pk).update(opc_gds_push_managed_trustlist_state=merged)

        try:
            await sync_to_async(merge_state)()
        except Exception as e:  # noqa: BLE001
            self.logger.warning('Could not persist managed trust-list state: %s', e)

    @classmethod
    def _trustlist_change_summary(
        cls,
        current: ua.TrustListDataType | None,
        effective: ua.TrustListDataType,
    ) -> str:
        """Summarize added and removed entries for audit messages."""
        if current is None:
            added = sum(len(getattr(effective, attribute, None) or []) for attribute in cls._TRUSTLIST_ATTRIBUTES)
            return f'{added} added, 0 removed'
        added = 0
        removed = 0
        for attribute in cls._TRUSTLIST_ATTRIBUTES:
            current_set = set(getattr(current, attribute, None) or [])
            effective_set = set(getattr(effective, attribute, None) or [])
            added += len(effective_set - current_set)
            removed += len(current_set - effective_set)
        return f'{added} added, {removed} removed'

    async def _verify_trustlist_deployment(
        self,
        expected_by_group: dict[str, ua.TrustListDataType],
        *,
        client: Client | None = None,
        application_only: bool = True,
    ) -> tuple[bool, str]:
        """Reconnect (or reuse a client) and verify deployed TrustLists match the expected state."""
        if not expected_by_group:
            return True, ''
        try:
            if client is None:
                verify_client = await self._create_secure_client()
            else:
                verify_client = client
            if client is None:
                async with verify_client:
                    nodes = await self._discover_trustlist_nodes(verify_client, application_only=application_only)
                    return await self._compare_deployed_trustlists(nodes, expected_by_group)
            nodes = await self._discover_trustlist_nodes(verify_client, application_only=application_only)
            return await self._compare_deployed_trustlists(nodes, expected_by_group)
        except Exception as e:  # noqa: BLE001
            return False, str(e)

    async def _compare_deployed_trustlists(
        self,
        nodes: list[dict[str, Any]],
        expected_by_group: dict[str, ua.TrustListDataType],
    ) -> tuple[bool, str]:
        """Compare discovered TrustLists with the expected normalized state."""
        by_name = {node['group_name']: node for node in nodes}
        for group_name, expected in expected_by_group.items():
            node = by_name.get(group_name)
            if node is None:
                return False, f'TrustList group "{group_name}" is missing after deployment'
            actual = await self._read_trustlist(node['trustlist_node'])
            if not self._trustlists_equal(actual, expected):
                return False, f'TrustList group "{group_name}" does not match the deployed state'
        return True, ''

    async def _update_single_trustlist(
        self,
        trustlist_node: Node,
        trustlist_data: ua.TrustListDataType,
        max_chunk_size: int = 1024,
        *,
        defer_apply: bool = False,
        group_name: str = '',
    ) -> bool:
        """Update a single TrustList node.

        Args:
            trustlist_node: The TrustList node to update.
            trustlist_data: TrustListDataType containing certificates and CRLs.
            max_chunk_size: Maximum size of each write chunk.
            defer_apply: Mark the transaction for a single ApplyChanges by the caller.
            group_name: Certificate group name used to scope the managed-state snapshot.

        Returns:
            True if successful, False otherwise.
        """
        current_trustlist = await self._read_trustlist(trustlist_node)
        effective_trustlist = self._effective_trustlist(current_trustlist, trustlist_data, group_name)
        return await self._write_trustlist(
            trustlist_node,
            effective_trustlist,
            max_chunk_size,
            defer_apply=defer_apply,
        )

    async def _write_trustlist(  # noqa: C901, PLR0912, PLR0915
        self,
        trustlist_node: Node,
        effective_trustlist: ua.TrustListDataType,
        max_chunk_size: int = 1024,
        *,
        defer_apply: bool = False,
    ) -> bool:
        """Write a prepared TrustList and optionally defer ApplyChanges."""
        file_handle = None
        self._last_trustlist_error = ''
        try:
            serialized_trustlist = struct_to_binary(effective_trustlist)
            self._validate_trustlist_limits(effective_trustlist, serialized_size=len(serialized_trustlist))
            max_chunk_size = self._effective_chunk_size(max_chunk_size)

            # Step 1: Open
            mode = ua.Variant(int(ua.OpenFileMode.Write | ua.OpenFileMode.EraseExisting), ua.VariantType.Byte)
            open_method = await trustlist_node.get_child('Open')
            file_handle = await trustlist_node.call_method(open_method.nodeid, mode)
            self.logger.debug('Opened TrustList, handle: %s', file_handle)

            # Step 2: Write in chunks
            write_method = await trustlist_node.get_child('Write')
            offset = 0
            chunk_count = 0

            while offset < len(serialized_trustlist):
                chunk = serialized_trustlist[offset : offset + max_chunk_size]
                await trustlist_node.call_method(
                    write_method.nodeid,
                    ua.Variant(file_handle, ua.VariantType.UInt32),
                    ua.Variant(chunk, ua.VariantType.ByteString),
                )
                offset += len(chunk)
                chunk_count += 1

            self.logger.debug('Wrote %d bytes in %d chunks', len(serialized_trustlist), chunk_count)

            # Step 3: CloseAndUpdate
            close_and_update_method = await trustlist_node.get_child('CloseAndUpdate')
            apply_changes_required = await trustlist_node.call_method(
                close_and_update_method.nodeid,
                ua.Variant(file_handle, ua.VariantType.UInt32),
            )
            file_handle = None
            self.logger.debug('Closed TrustList, ApplyChanges required: %s', apply_changes_required)

            # Step 4: ApplyChanges if required
            if apply_changes_required:
                if defer_apply:
                    self._apply_changes_required = True
                else:
                    server_config_node = trustlist_node
                    for _ in range(3):
                        parent = await server_config_node.get_parent()
                        if parent is None:
                            msg = 'TrustList node is missing its ServerConfiguration parent.'
                            self._raise_gds_push_error(msg)
                        server_config_node = parent

                    apply_changes = await server_config_node.get_child('ApplyChanges')
                    try:
                        await server_config_node.call_method(apply_changes.nodeid)
                    except Exception as e:
                        if not self._is_server_halted(e):
                            raise
                        self.logger.info('Server halted to apply TrustList changes; reconnect required')

        except GdsPushError:
            raise
        except Exception as e:
            self.logger.exception('Failed to update trustlist')
            self._last_trustlist_error = self._status_error(e, 'TrustList write')
            return False
        else:
            return True
        finally:
            if file_handle is not None:
                with contextlib.suppress(Exception):
                    close_method = await trustlist_node.get_child('Close')
                    await trustlist_node.call_method(
                        close_method.nodeid,
                        ua.Variant(file_handle, ua.VariantType.UInt32),
                    )

    # ========================================================================
    # Public API - Update Server Certificate
    # ========================================================================

    async def update_server_certificate(self) -> tuple[bool, str, bytes | None]:  # noqa: C901, PLR0911, PLR0912, PLR0915
        """Update server certificate using CSR-based workflow.

        Implements OPC UA Part 12 Section 7.7.4 UpdateCertificate workflow.

        Returns:
            Tuple of (success: bool, message: str, certificate: bytes | None).
        """
        self._apply_changes_attempted = False
        self._certificate_mutation_started = False
        rollover = await self._get_active_rollover()
        if rollover is not None and not await self._device_has_rollover_trustlists(rollover):
            return (
                False,
                (
                    'Cannot replace the server certificate until this device has received both the old '
                    'and new CA TrustLists.'
                ),
                None,
            )
        client = None
        try:
            client = await self._create_secure_client()

            try:
                async with client:
                    await self._read_server_capabilities(client)
                    self._apply_changes_required = False
                    cert_groups = await self._discover_certificate_groups(client)
                    if not cert_groups:
                        return False, 'No certificate groups found on server', None

                    if self.server_truststore is not None:
                        trustlist_nodes = await self._discover_trustlist_nodes(client)
                        desired_trustlist = await self._build_trustlist_for_server()
                        current_by_group = {
                            node_info['group_name']: await self._read_trustlist(node_info['trustlist_node'])
                            for node_info in trustlist_nodes
                        }
                        if not self._required_trust_material_present(current_by_group, desired_trustlist):
                            return (
                                False,
                                (
                                    'Required issuer certificates or CRLs are not present in the server TrustList; '
                                    'run the TrustList update before replacing the certificate.'
                                ),
                                None,
                            )

                    success_count = 0
                    target_count = 0
                    messages = []
                    issued_certificates: list[bytes] = []
                    issued_chains: list[list[bytes]] = []
                    replaced_server_cert_ders: list[bytes] = []
                    config = getattr(self.device, 'opc_ua_gds_push_config', None)
                    regenerate_private_key = bool(getattr(config, 'opc_gds_push_regenerate_server_key', False))
                    now = dt.datetime.now(dt.UTC)

                    for group in cert_groups:
                        group_name = group['name']
                        targets = self._renewal_slots(
                            group,
                            due_only=False,
                            threshold_days=0,
                            now=now,
                            allow_empty=True,
                        )
                        target_count += len(targets)

                        for slot in targets:
                            if slot.get('certificate'):
                                replaced_server_cert_ders.append(bytes(slot['certificate']))
                            success, cert_bytes, chain_bytes = await self._update_single_certificate(
                                client=client,
                                certificate_group_id=group['node_id'],
                                certificate_type_id=slot.get('certificate_type_id'),
                                regenerate_private_key=regenerate_private_key,
                                defer_apply=True,
                            )

                            if success and cert_bytes is not None:
                                success_count += 1
                                messages.append(f'✓ {group_name}')
                                issued_certificates.append(cert_bytes)
                                issued_chains.append(chain_bytes or [])
                            else:
                                messages.append(f'✗ {group_name}')

                    if success_count == target_count and self._apply_changes_required:
                        await self._apply_changes(client)
                    elif success_count != target_count:
                        await self._cancel_changes(client)

            except Exception as connect_error:
                if 'certificate mismatch' in str(connect_error).lower():
                    await self._log_certificate_mismatch_details(client)
                    self.logger.exception('Certificate mismatch detected - server truststore may need updating')
                raise

            if success_count == target_count:
                verified = False
                verification_error = ''
                if issued_certificates:
                    for candidate in issued_certificates:
                        verified, verification_error = await self._verify_server_connection(candidate)
                        if verified:
                            break
                else:
                    verified, verification_error = await self._verify_server_connection()
                if issued_certificates and not verified:
                    return (
                        False,
                        (
                            'Certificate update was applied but no expected certificate could be verified: '
                            f'{verification_error}'
                        ),
                        None,
                    )
                verification_note = (
                    '; reconnect verified' if verified else f'; reconnect verification failed: {verification_error}'
                )
                if issued_certificates:
                    merged_chain: list[bytes] = []
                    for chain in issued_chains:
                        for certificate_der in chain:
                            if certificate_der not in merged_chain:
                                merged_chain.append(certificate_der)
                    try:
                        await self._update_truststore_with_new_certificate(
                            issued_certificates,
                            merged_chain,
                            replaced_server_cert_ders=replaced_server_cert_ders,
                        )
                    except Exception as e:  # noqa: BLE001
                        return (
                            False,
                            (
                                'Certificates were activated remotely but the local server truststore could not be '
                                f'updated: {e}'
                            ),
                            None,
                        )
                    if rollover is not None and not await self._record_rollover_certificate_replacement(rollover):
                        verification_note += '; rollover certificate replacement not confirmed for every slot'
                msg = (
                    f'Successfully updated {success_count}/{target_count} certificate(s): '
                    f'{", ".join(messages)}{verification_note}'
                )
                return True, msg, issued_certificates[0] if issued_certificates else None

            if success_count:
                msg = f'Updated only {success_count}/{target_count} certificate(s): {", ".join(messages)}'
                return False, msg, None

        except Exception as e:
            self.logger.exception('Failed to update server certificate')
            return False, self._status_error(e, 'Server certificate update'), None
        else:
            return False, 'Failed to update any certificate', None

    async def update_trustlist_and_certificate(self) -> tuple[bool, str, bytes | None]:  # noqa: C901, PLR0911, PLR0912, PLR0915
        """Apply the trust list and server certificate in one transaction (Section 7.7.2)."""
        issued_certificates: list[bytes] = []
        issued_chains: list[list[bytes]] = []
        replaced_server_cert_ders: list[bytes] = []
        messages: list[str] = []
        self._apply_changes_attempted = False
        self._certificate_mutation_started = False
        rollover = await self._get_active_rollover()
        rollover_ready = rollover is None or await self._device_has_rollover_trustlists(rollover)
        deferred_certificate = False

        try:
            client = await self._create_secure_client()
            async with client:
                await self._read_server_capabilities(client)
                self._apply_changes_required = False

                trustlist_nodes = await self._discover_trustlist_nodes(client)
                if not trustlist_nodes:
                    return False, 'No TrustList nodes found on server', None
                cert_groups = await self._discover_certificate_groups(client)
                if not cert_groups:
                    return False, 'No certificate groups found on server', None

                trustlist = await self._build_trustlist_for_server()
                rejected = await self._read_rejected_certificates(client)

                trustlist_success = 0
                effective_by_group: dict[str, ua.TrustListDataType] = {}
                current_by_group: dict[str, ua.TrustListDataType | None] = {}
                prepared: list[tuple[dict[str, Any], ua.TrustListDataType, str]] = []
                for node_info in trustlist_nodes:
                    group_name = node_info['group_name']
                    current = await self._read_trustlist(node_info['trustlist_node'])
                    current_by_group[group_name] = current
                    effective = self._effective_trustlist(current, trustlist, group_name)
                    effective_by_group[group_name] = effective
                    prepared.append((node_info, effective, self._trustlist_change_summary(current, effective)))
                for node_info, effective, summary in prepared:
                    group_name = node_info['group_name']
                    success = await self._write_trustlist(node_info['trustlist_node'], effective, defer_apply=True)
                    trustlist_success += int(success)
                    reason = f': {self._last_trustlist_error}' if not success and self._last_trustlist_error else ''
                    messages.append(f'{"✓" if success else "✗"} trustlist {group_name} ({summary}){reason}')
                if trustlist_success != len(trustlist_nodes):
                    await self._cancel_changes(client)
                    return False, f'Trustlist update failed before certificate update: {", ".join(messages)}', None

                config = getattr(self.device, 'opc_ua_gds_push_config', None)
                regenerate_private_key = bool(getattr(config, 'opc_gds_push_regenerate_server_key', False))

                if rollover is not None and not rollover_ready:
                    deferred_certificate = True
                    messages.append('certificate replacement deferred until both TrustLists are verified')
                else:
                    certificate_success = 0
                    certificate_targets = 0
                    now = dt.datetime.now(dt.UTC)
                    for group in cert_groups:
                        group_name = group['name']
                        for slot in self._renewal_slots(
                            group,
                            due_only=False,
                            threshold_days=0,
                            now=now,
                            allow_empty=True,
                        ):
                            certificate_targets += 1
                            if slot.get('certificate'):
                                replaced_server_cert_ders.append(bytes(slot['certificate']))
                            success, cert_bytes, chain_bytes = await self._update_single_certificate(
                                client=client,
                                certificate_group_id=group['node_id'],
                                certificate_type_id=slot.get('certificate_type_id'),
                                regenerate_private_key=regenerate_private_key,
                                defer_apply=True,
                            )
                            certificate_success += int(success)
                            messages.append(f'{"✓" if success else "✗"} certificate {group_name}')
                            if success and cert_bytes is not None:
                                issued_certificates.append(cert_bytes)
                                issued_chains.append(chain_bytes or [])
                        if certificate_success != certificate_targets:
                            await self._cancel_changes(client)
                            return False, f'Certificate update failed: {", ".join(messages)}', None

                if self._apply_changes_required:
                    await self._apply_changes(client)
        except Exception as e:
            self.logger.exception('Failed to update trustlist and certificate')
            return False, self._status_error(e, 'Combined GDS Push update'), None

        verified = False
        verification_error = ''
        if issued_certificates:
            for candidate in await self._verification_certificates(issued_certificates):
                verified, verification_error = await self._verify_server_connection(candidate)
                if verified:
                    break
            if not verified:
                return (
                    False,
                    (
                        'TrustList and certificate update was applied but no expected certificate could be '
                        f'verified: {verification_error}'
                    ),
                    None,
                )
        else:
            verified, verification_error = await self._verify_server_connection()
        verification_note = (
            '; reconnect verified' if verified else f'; reconnect verification failed: {verification_error}'
        )
        if issued_certificates:
            merged_chain: list[bytes] = []
            for chain in issued_chains:
                for certificate_der in chain:
                    if certificate_der not in merged_chain:
                        merged_chain.append(certificate_der)
            try:
                await self._update_truststore_with_new_certificate(
                    issued_certificates,
                    merged_chain,
                    replaced_server_cert_ders=replaced_server_cert_ders,
                )
            except Exception as e:  # noqa: BLE001
                return (
                    False,
                    (f'Certificates were activated remotely but the local server truststore could not be updated: {e}'),
                    None,
                )
        trustlist_verified, trustlist_error = await self._verify_trustlist_deployment(effective_by_group)
        state_note = ''
        if verified and trustlist_verified:
            rollover_confirmed = True
            if rollover is not None:
                await self._record_rollover_trustlist_deployment(rollover, effective_by_group)
                rollover_confirmed = await self._record_rollover_certificate_replacement(rollover)
            state_by_group = self._compute_managed_state(
                current_by_group,
                dict.fromkeys(effective_by_group, trustlist),
                adopt_all=self._trustlist_mode() == 'authoritative',
            )
            await self._record_managed_trustlist_state(state_by_group)
            state_note = '; trust lists verified'
            if not rollover_confirmed:
                state_note += '; rollover certificate replacement not confirmed for every slot'
            if deferred_certificate:
                state_note += '; certificate replacement deferred until the next reconciliation'
        else:
            state_note = f'; trust list verification failed: {trustlist_error}'
            self.logger.warning('Trust list verification failed for device %s: %s', self.device.pk, trustlist_error)
        rejected_note = f'; {len(rejected)} rejected certificate(s) on server' if rejected else ''
        fully_verified = verified and trustlist_verified
        outcome = 'Successfully updated' if fully_verified else 'Applied with unverified state'
        result_message = (
            f'{outcome} trustlist and certificate: {", ".join(messages)}{rejected_note}{verification_note}{state_note}'
        )
        return fully_verified, result_message, issued_certificates[0] if issued_certificates else None

    @staticmethod
    def _describe_trust_entry(der: bytes, attribute: str) -> dict[str, Any]:
        """Return a JSON-safe description of a certificate or CRL entry."""
        if attribute.endswith('Crls'):
            try:
                crl = x509.load_der_x509_crl(der)
            except Exception:  # noqa: BLE001
                return {'sha256': hashlib.sha256(der).hexdigest()}
            return {
                'sha256': hashlib.sha256(der).hexdigest(),
                'issuer': crl.issuer.rfc4514_string(),
                'next_update': crl.next_update_utc.isoformat() if crl.next_update_utc else None,
            }
        return GdsPushService._describe_certificate(der)

    async def preview_authoritative_trustlist(self) -> tuple[bool, str, dict[str, Any]]:
        """Read the current targeted TrustLists and list entries authoritative mode would remove."""
        removals: dict[str, dict[str, list[dict[str, Any]]]] = {}
        try:
            from devices.models import GdsPushCertificateMapping  # noqa: PLC0415

            mapped = await sync_to_async(
                lambda: list(
                    GdsPushCertificateMapping.objects.filter(device=self.device, enabled=True).values_list(
                        'certificate_group_name', 'certificate_group_id'
                    )
                )
            )()
            mapped_names = {name for name, _group_id in mapped if name}
            mapped_ids = {
                node_id
                for _name, group_id in mapped
                if group_id is not None and (node_id := self._stored_node_id(group_id)) is not None
            }

            client = await self._create_secure_client()
            async with client:
                nodes = await self._discover_trustlist_nodes(client, application_only=False)
                nodes = [
                    node_info
                    for node_info in nodes
                    if node_info.get('is_application', True)
                    or node_info['group_name'] in mapped_names
                    or node_info['group_node'].nodeid in mapped_ids
                ]
                desired = await self._build_trustlist_for_server()
                for node_info in nodes:
                    current = await self._read_trustlist(node_info['trustlist_node'])
                    group_removals: dict[str, list[dict[str, Any]]] = {}
                    for attribute in self._TRUSTLIST_ATTRIBUTES:
                        desired_set = set(getattr(desired, attribute, None) or [])
                        removed = [der for der in (getattr(current, attribute, None) or []) if der not in desired_set]
                        if removed:
                            group_removals[attribute] = [self._describe_trust_entry(der, attribute) for der in removed]
                    if group_removals:
                        removals[node_info['group_name']] = group_removals
        except Exception as e:
            self.logger.exception('Could not preview authoritative trust-list changes')
            return False, self._status_error(e, 'Authoritative TrustList preview'), {}

        total = sum(len(entries) for groups in removals.values() for entries in groups.values())
        return True, f'{total} trust-list entr{"y" if total == 1 else "ies"} would be removed', removals

    @staticmethod
    def _group_slots(group: dict[str, Any]) -> list[dict[str, Any]]:
        """Return the certificate slots modelled for a group.

        ``certificate_slots`` is populated by discovery from ``GetCertificates``.
        The fallback keeps older callers/tests that only provide a single
        ``certificate_type_id`` and ``current_certificates`` mapping working.
        """
        slots = group.get('certificate_slots')
        if slots is not None:
            return list(slots)
        type_id = group.get('certificate_type_id') or CertificateTypes.APPLICATION_CERTIFICATE
        current = group.get('current_certificates') or {}
        certificate_der = current.get(type_id)
        if certificate_der is None and current:
            certificate_der = next(iter(current.values()))
        return [
            {
                'certificate_type_id': type_id,
                'certificate': certificate_der,
                'inventory_known': 'current_certificates' in group,
            }
        ]

    def _certificate_slot_due(
        self,
        slot: dict[str, Any],
        threshold_days: int,
        now: dt.datetime,
    ) -> bool:
        """Return whether an installed slot is due for renewal."""
        certificate_der = slot.get('certificate')
        if certificate_der is None:
            return False
        try:
            certificate = x509.load_der_x509_certificate(bytes(certificate_der))
        except Exception as e:  # noqa: BLE001
            self.logger.warning('Could not parse a current certificate slot: %s', e)
            return True
        if threshold_days <= 0:
            return True
        return certificate.not_valid_after_utc <= now + dt.timedelta(days=threshold_days)

    def _due_certificate_slots(
        self,
        group: dict[str, Any],
        threshold_days: int,
        now: dt.datetime,
    ) -> list[dict[str, Any]]:
        """Return installed slots that need renewal; unknown or empty slots are not inferred as due."""
        return [slot for slot in self._group_slots(group) if self._certificate_slot_due(slot, threshold_days, now)]

    def _unknown_inventory_groups(self, groups: list[dict[str, Any]]) -> list[str]:
        """Return groups whose certificate inventory cannot be established."""
        return [
            group['name']
            for group in groups
            if any(
                slot.get('certificate') is None and slot.get('inventory_known') is False
                for slot in self._group_slots(group)
            )
        ]

    def _renewal_slots(
        self,
        group: dict[str, Any],
        *,
        due_only: bool,
        threshold_days: int,
        now: dt.datetime,
        allow_empty: bool,
    ) -> list[dict[str, Any]]:
        """Select all due or installed slots that the caller may renew."""
        slots = self._group_slots(group)
        if due_only:
            slots = [slot for slot in slots if self._certificate_slot_due(slot, threshold_days, now)]
            if not slots:
                return []
        if not slots:
            if not allow_empty:
                return []
            return [
                {
                    'certificate_type_id': group.get('certificate_type_id') or CertificateTypes.APPLICATION_CERTIFICATE,
                    'certificate': None,
                    'inventory_known': True,
                }
            ]
        return slots

    async def _new_ca_certificate(self, rollover: CaRolloverModel) -> x509.Certificate | None:
        """Return the replacement CA certificate, if the rollover has one."""
        new_ca = await sync_to_async(lambda: rollover.new_issuing_ca)()
        if new_ca is None:
            return None
        new_ca_model = await sync_to_async(lambda: new_ca.ca_certificate_model)()
        if new_ca_model is None:
            return None
        return await sync_to_async(new_ca_model.get_certificate_serializer().as_crypto)()

    @staticmethod
    def _slot_issued_by(certificate_der: bytes | None, ca_certificate: x509.Certificate | None) -> bool:
        """Return whether a slot is already issued by the given CA."""
        if certificate_der is None or ca_certificate is None:
            return True
        try:
            current_certificate = x509.load_der_x509_certificate(bytes(certificate_der))
            current_certificate.verify_directly_issued_by(ca_certificate)
        except (InvalidSignature, ValueError, TypeError):
            return False
        return True

    async def reconcile(self) -> tuple[bool, str, bytes | None]:  # noqa: C901, PLR0911, PLR0912, PLR0915
        """Reconcile the device trust lists and certificate groups with the desired state.

        The periodic task uses this as its single entry point. Trust-list changes and
        certificate renewals are evaluated independently from the device's actual
        inventory; unchanged trust lists are not written and no ApplyChanges is sent
        when neither side needs an update.
        """
        self._apply_changes_attempted = False
        self._certificate_mutation_started = False
        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        threshold_days = getattr(config, 'opc_gds_push_renewal_threshold_days', 30) or 0
        now = dt.datetime.now(dt.UTC)
        issued_certificates: list[bytes] = []
        issued_chains: list[list[bytes]] = []
        replaced_server_cert_ders: list[bytes] = []
        messages: list[str] = []
        rollover = await self._get_active_rollover()
        rollover_ready = rollover is None or await self._device_has_rollover_trustlists(rollover)

        try:
            client = await self._create_secure_client()
            async with client:
                await self._read_server_capabilities(client)
                self._apply_changes_required = False

                cert_groups = await self._discover_certificate_groups(client)
                if not cert_groups:
                    return False, 'No certificate groups found on server', None
                trustlist_nodes = await self._discover_trustlist_nodes(client)

                desired: ua.TrustListDataType | None = None
                trustlist_writes: list[tuple[dict[str, Any], ua.TrustListDataType]] = []
                effective_by_group: dict[str, ua.TrustListDataType] = {}
                current_by_group: dict[str, ua.TrustListDataType | None] = {}
                if trustlist_nodes:
                    desired = await self._build_trustlist_for_server()
                    for node_info in trustlist_nodes:
                        current = await self._read_trustlist(node_info['trustlist_node'])
                        group_name = node_info['group_name']
                        current_by_group[group_name] = current
                        effective = self._effective_trustlist(current, desired, group_name)
                        if not self._trustlists_equal(current, effective):
                            trustlist_writes.append((node_info, effective))
                            effective_by_group[group_name] = effective

                if rollover is not None and not rollover_ready:
                    rollover_ready = await self._record_rollover_trustlist_deployment(rollover, current_by_group)

                due_targets: list[tuple[dict[str, Any], dict[str, Any]]] = []
                if rollover is not None:
                    if rollover_ready:
                        new_ca_certificate = await self._new_ca_certificate(rollover)
                        for group in cert_groups:
                            candidates = [
                                slot
                                for slot in self._group_slots(group)
                                if not self._slot_issued_by(slot.get('certificate'), new_ca_certificate)
                            ]
                            due_targets.extend((group, slot) for slot in candidates)
                else:
                    for group in cert_groups:
                        due_targets.extend(
                            (group, slot) for slot in self._due_certificate_slots(group, threshold_days, now)
                        )

                unknown_groups = self._unknown_inventory_groups(cert_groups)
                rollover_certificate_recovered = False
                if (
                    rollover is not None
                    and isinstance(rollover, CaRolloverModel)
                    and not due_targets
                    and not await self._device_has_rollover_certificate_replacement(rollover)
                ):
                    new_ca_certificate = await self._new_ca_certificate(rollover)
                    all_slots = [slot for group in cert_groups for slot in self._group_slots(group)]
                    if bool(all_slots) and all(
                        slot.get('certificate') is not None
                        and self._slot_issued_by(slot.get('certificate'), new_ca_certificate)
                        for slot in all_slots
                    ):
                        rollover_ready = rollover_ready or await self._record_rollover_trustlist_deployment(
                            rollover, current_by_group
                        )
                        if rollover_ready:
                            verified_rollover, _error = await self._verify_server_connection()
                            if verified_rollover and await self._record_rollover_certificate_replacement(rollover):
                                rollover_certificate_recovered = True

                if not trustlist_writes and not due_targets:
                    if rollover_certificate_recovered:
                        return True, 'Rollover certificate replacement was already active and is now verified', None
                    if unknown_groups:
                        return (
                            False,
                            (
                                'Certificate inventory is unknown for group(s) '
                                f'{", ".join(unknown_groups)}; renewal was not inferred.'
                            ),
                            None,
                        )
                    return True, 'No certificate or trust list update required', None

                if due_targets and not trustlist_nodes:
                    return (
                        False,
                        'No TrustList nodes found; cannot ensure issuer certificates and CRLs before renewal',
                        None,
                    )

                for node_info, effective in trustlist_writes:
                    group_name = node_info['group_name']
                    summary = self._trustlist_change_summary(current_by_group[group_name], effective)
                    success = await self._write_trustlist(node_info['trustlist_node'], effective, defer_apply=True)
                    reason = f': {self._last_trustlist_error}' if not success and self._last_trustlist_error else ''
                    messages.append(f'{"✓" if success else "✗"} trustlist {group_name} ({summary}){reason}')
                    if not success:
                        await self._cancel_changes(client)
                        return False, f'Trust list update failed: {", ".join(messages)}', None

                regenerate_private_key = bool(getattr(config, 'opc_gds_push_regenerate_server_key', False))
                for group, slot in due_targets:
                    group_name = group['name']
                    if slot.get('certificate'):
                        replaced_server_cert_ders.append(bytes(slot['certificate']))
                    success, cert_bytes, chain_bytes = await self._update_single_certificate(
                        client=client,
                        certificate_group_id=group['node_id'],
                        certificate_type_id=slot.get('certificate_type_id'),
                        regenerate_private_key=regenerate_private_key,
                        defer_apply=True,
                    )
                    messages.append(f'{"✓" if success else "✗"} certificate {group_name}')
                    if not success:
                        await self._cancel_changes(client)
                        return False, f'Certificate renewal failed: {", ".join(messages)}', None
                    if cert_bytes is not None:
                        issued_certificates.append(cert_bytes)
                        issued_chains.append(chain_bytes or [])

                if self._apply_changes_required:
                    await self._apply_changes(client)
        except Exception as e:
            self.logger.exception('GDS Push reconciliation failed')
            return False, self._status_error(e, 'GDS Push reconciliation'), None

        verified = False
        verification_error = ''
        if issued_certificates:
            for candidate in await self._verification_certificates(issued_certificates):
                verified, verification_error = await self._verify_server_connection(candidate)
                if verified:
                    break
            if not verified:
                return (
                    False,
                    (
                        'Certificate renewal was applied but no expected certificate could be verified: '
                        f'{verification_error}'
                    ),
                    None,
                )
        else:
            verified, verification_error = await self._verify_server_connection()
        verification_note = (
            '; reconnect verified' if verified else f'; reconnect verification failed: {verification_error}'
        )
        if issued_certificates:
            merged_chain: list[bytes] = []
            for chain in issued_chains:
                for certificate_der in chain:
                    if certificate_der not in merged_chain:
                        merged_chain.append(certificate_der)
            try:
                await self._update_truststore_with_new_certificate(
                    issued_certificates,
                    merged_chain,
                    replaced_server_cert_ders=replaced_server_cert_ders,
                )
            except Exception as e:  # noqa: BLE001
                return (
                    False,
                    (f'Certificates were activated remotely but the local server truststore could not be updated: {e}'),
                    None,
                )
        state_note = ''
        trustlist_verified = True
        if effective_by_group:
            trustlist_verified, trustlist_error = await self._verify_trustlist_deployment(effective_by_group)
            if verified and trustlist_verified and desired is not None:
                if rollover is not None:
                    await self._record_rollover_trustlist_deployment(rollover, effective_by_group)
                state_by_group = self._compute_managed_state(
                    current_by_group,
                    dict.fromkeys(effective_by_group, desired),
                    adopt_all=self._trustlist_mode() == 'authoritative',
                )
                await self._record_managed_trustlist_state(state_by_group)
                state_note = '; trust lists verified'
            else:
                state_note = f'; trust list verification failed: {trustlist_error}'
                self.logger.warning('Trust list verification failed for device %s: %s', self.device.pk, trustlist_error)
        if (
            rollover is not None
            and verified
            and trustlist_verified
            and not await self._record_rollover_certificate_replacement(rollover)
        ):
            state_note += '; rollover certificate replacement not confirmed for every slot'
        if unknown_groups:
            state_note += f'; certificate inventory unknown for {", ".join(unknown_groups)}'
        summary = ', '.join(messages) if messages else 'trust lists and certificates already current'
        fully_verified = verified and trustlist_verified
        outcome = 'Reconciliation complete' if fully_verified else 'Reconciliation applied with unverified state'
        return (
            fully_verified,
            f'{outcome}: {summary}{verification_note}{state_note}',
            issued_certificates[0] if issued_certificates else None,
        )

    async def _discover_certificate_groups(  # noqa: C901, PLR0912, PLR0915
        self,
        client: Client,
        *,
        application_only: bool = True,
        configuration_node: Any = None,
    ) -> list[dict[str, Any]]:
        """Discover certificate groups and their certificate types.

        With ``application_only`` only groups whose Purpose/CertificateTypes identify
        application certificates are returned. Mapping-based management also discovers
        HTTPS/TLS and user-certificate groups.
        """
        groups = []
        security_config = await self._get_security_config()

        try:
            if configuration_node is None:
                server_node = client.get_node('ns=0;i=2253')
                server_config = await server_node.get_child('ServerConfiguration')
            else:
                server_config = configuration_node
            cert_groups_node = await server_config.get_child('CertificateGroups')

            group_nodes = await cert_groups_node.get_children()

            for group_node in group_nodes:
                try:
                    name = await group_node.read_browse_name()
                    group_name = name.Name
                    purpose, certificate_types = await self._read_group_properties(group_node)
                    is_application = self._is_application_group(group_name, purpose, certificate_types)

                    if application_only and not is_application:
                        self.logger.info('Skipping non-application certificate group: %s', group_name)
                        continue

                    if is_application:
                        certificate_type_id = self._select_application_certificate_type(
                            certificate_types, security_config
                        )
                    else:
                        certificate_type_id = next(
                            (
                                type_id
                                for type_id in certificate_types
                                if (type_identifier := self._node_id_int(type_id)) is not None
                                and self._is_certificate_type_permitted(type_identifier, security_config)
                            ),
                            None,
                        )
                    if certificate_type_id is None:
                        self.logger.warning(
                            'Certificate group %s permits no certificate type allowed by SecurityConfig',
                            group_name,
                        )
                        continue

                    current_certificates = await self._read_group_certificates(
                        client, group_node.nodeid, configuration_node
                    )
                    inventory_known = current_certificates is not None
                    current_certificates = current_certificates or {}
                    current_type = next(
                        (type_id for type_id in certificate_types if type_id in current_certificates),
                        None,
                    )
                    current_type_id = self._node_id_int(current_type) if current_type is not None else None
                    if (
                        current_type is not None
                        and current_type_id is not None
                        and self._is_certificate_type_permitted(current_type_id, security_config)
                    ):
                        certificate_type_id = current_type

                    certificate_slots = []
                    unpermitted_certificate_types = []
                    for type_id, certificate_der in current_certificates.items():
                        type_identifier = self._node_id_int(type_id)
                        if type_identifier is None or not self._is_certificate_type_permitted(
                            type_identifier, security_config
                        ):
                            self.logger.warning(
                                'Certificate group %s has an active type %s not permitted by SecurityConfig',
                                group_name,
                                type_id,
                            )
                            unpermitted_certificate_types.append(type_id)
                            continue
                        certificate_slots.append(
                            {
                                'certificate_type_id': type_id,
                                'certificate': certificate_der,
                                'inventory_known': True,
                            }
                        )
                    if not inventory_known:
                        certificate_slots = [
                            {
                                'certificate_type_id': certificate_type_id,
                                'certificate': None,
                                'inventory_known': False,
                            }
                        ]

                    groups.append(
                        {
                            'name': group_name,
                            'node_id': group_node.nodeid,
                            'group_node': group_node,
                            'purpose': purpose,
                            'is_application': is_application,
                            'certificate_type_id': certificate_type_id,
                            'certificate_types': certificate_types,
                            'certificate_inventory_known': inventory_known,
                            'current_certificates': current_certificates,
                            'certificate_slots': certificate_slots,
                            'unpermitted_certificate_types': unpermitted_certificate_types,
                        }
                    )

                except GdsPushError:
                    raise
                except Exception as e:  # noqa: BLE001
                    self.logger.warning('Failed to process group: %s', e)
                    continue

            # Older servers without GetCertificates still expose the certificate they use
            # for the authenticated endpoint. Only use it when there is exactly one
            # application group; it is not evidence for any other slot.
            if len(groups) == 1 and not groups[0]['certificate_inventory_known']:
                endpoint_certificate = self._client_peer_certificate(client)
                if endpoint_certificate is not None:
                    selected_type = groups[0]['certificate_type_id']
                    groups[0]['certificate_slots'] = [
                        {
                            'certificate_type_id': selected_type,
                            'certificate': endpoint_certificate,
                            'inventory_known': False,
                        }
                    ]
                    groups[0]['current_certificates'] = {selected_type: endpoint_certificate}
                    self.logger.info(
                        'GetCertificates unavailable; using the authenticated endpoint certificate for group %s',
                        groups[0]['name'],
                    )

        except GdsPushError:
            raise
        except Exception:
            self.logger.exception('Failed to discover certificate groups')

        return groups

    @staticmethod
    def _describe_certificate(certificate_der: bytes) -> dict[str, Any]:
        """Return a JSON-safe summary of a DER certificate."""
        summary: dict[str, Any] = {'sha256': hashlib.sha256(certificate_der).hexdigest()}
        try:
            certificate = x509.load_der_x509_certificate(certificate_der)
        except Exception:  # noqa: BLE001
            return summary
        summary.update(
            {
                'subject': certificate.subject.rfc4514_string(),
                'issuer': certificate.issuer.rfc4514_string(),
                'serial': format(certificate.serial_number, 'x'),
                'not_after': certificate.not_valid_after_utc.isoformat(),
            }
        )
        return summary

    async def _mapping_profile(self, mapping: Any) -> Any:
        """Resolve the credential override, group override, default or credential profile."""
        from devices.models import GdsPushCertificateMapping  # noqa: PLC0415

        if not isinstance(mapping, GdsPushCertificateMapping):
            return None
        if mapping.profile_override_id is not None:
            return mapping.profile_override
        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        group_overrides = getattr(config, 'opc_gds_push_group_profile_overrides', {}) or {}
        selected = group_overrides.get(str(mapping.certificate_group_id))
        domain = await sync_to_async(lambda: self.device.domain)()
        if selected and domain is not None:
            try:
                return await sync_to_async(domain.get_allowed_cert_profile)(str(selected))
            except ValueError:
                pass
        type_identifier = self._node_id_int_from_string(mapping.certificate_type_id) or -1
        default_name = self.default_profile_for_type_id(type_identifier)
        if default_name and domain is not None:
            try:
                return await sync_to_async(domain.get_allowed_cert_profile)(default_name)
            except ValueError:
                pass
        credential = await sync_to_async(lambda: mapping.issued_credential)()
        return await sync_to_async(lambda: credential.certificate_profile)()

    @staticmethod
    def _node_id_int_from_string(node_id: str) -> int | None:
        """Return the numeric identifier of a stored ns=0 NodeId string."""
        try:
            parsed = ua.NodeId.from_string(node_id)
        except (ValueError, TypeError):
            return None
        return parsed.Identifier if parsed.NamespaceIndex == 0 and isinstance(parsed.Identifier, int) else None

    @staticmethod
    def _node_id_string(node_id: ua.NodeId) -> str:
        """Return a stable stored representation of a NodeId."""
        return node_id.to_string()

    @staticmethod
    def _stored_node_id(value: str) -> ua.NodeId | None:
        """Parse a stored NodeId string, returning None when it is invalid."""
        try:
            return ua.NodeId.from_string(str(value))
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _mapping_group(mapping: Any, groups: list[dict[str, Any]]) -> dict[str, Any] | None:
        """Match a stored mapping to a discovered group by stable NodeId or browse name."""
        stored = GdsPushService._stored_node_id(mapping.certificate_group_id)
        for group in groups:
            if stored is not None and group['node_id'] == stored:
                return group
            if str(group['node_id']) == str(mapping.certificate_group_id):
                return group
        for group in groups:
            if mapping.certificate_group_name and group['name'] == mapping.certificate_group_name:
                return group
        return None

    @staticmethod
    def _mapping_type(mapping: Any, group: dict[str, Any]) -> ua.NodeId | None:
        """Match a stored mapping to a certificate type advertised by the group."""
        stored = GdsPushService._stored_node_id(mapping.certificate_type_id)
        certificate_types: list[ua.NodeId] = group.get('certificate_types') or []
        for type_id in certificate_types:
            if stored is not None and type_id == stored:
                return type_id
            if str(type_id) == str(mapping.certificate_type_id):
                return type_id
        for type_id in certificate_types:
            type_identifier = GdsPushService._node_id_int(type_id)
            if type_identifier is not None and str(type_identifier) == str(mapping.certificate_type_id):
                return type_id
        if mapping.certificate_type_name:
            for type_id in certificate_types:
                type_identifier = GdsPushService._node_id_int(type_id)
                if (
                    type_identifier is not None
                    and GdsPushService.certificate_type_name(type_identifier) == mapping.certificate_type_name
                ):
                    return type_id
        return None

    async def _record_mapping_status(
        self,
        mapping: Any,
        status: str,
        message: str,
        fingerprint: str = '',
    ) -> None:
        """Persist one mapping result without touching its certificate state."""
        from devices.models import GdsPushCertificateMapping  # noqa: PLC0415

        if not isinstance(mapping, GdsPushCertificateMapping):
            return
        now = dt.datetime.now(dt.UTC)
        values: dict[str, Any] = {
            'deployment_status': status,
            'last_message': message[:2000],
            'last_certificate_fingerprint': fingerprint,
        }
        if status in (
            GdsPushCertificateMapping.DeploymentStatus.PENDING,
            GdsPushCertificateMapping.DeploymentStatus.DEPLOYED,
        ):
            values['last_deployed_at'] = now
        if status == GdsPushCertificateMapping.DeploymentStatus.DEPLOYED:
            values['last_verified_at'] = now
        await sync_to_async(lambda: GdsPushCertificateMapping.objects.filter(pk=mapping.pk).update(**values))()

    @staticmethod
    def _verify_https_endpoint(url: str, expected_der: bytes) -> tuple[bool, str]:
        """Read the configured HTTPS endpoint certificate and compare it to the deployed leaf."""
        parsed = urlparse(url)
        if parsed.scheme not in ('https', 'opc.https') or not parsed.hostname:
            return False, 'The configured HTTPS endpoint URL is not valid.'
        port = parsed.port or 443
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with (
                socket.create_connection((parsed.hostname, port), timeout=10) as raw_socket,
                context.wrap_socket(raw_socket, server_hostname=parsed.hostname) as tls_socket,
            ):
                presented = tls_socket.getpeercert(binary_form=True)
        except OSError as e:
            return False, f'HTTPS endpoint could not be reached: {e}'
        if not presented:
            return False, 'HTTPS endpoint did not present a certificate.'
        expected_fingerprint = hashlib.sha256(expected_der).hexdigest()
        presented_fingerprint = hashlib.sha256(presented).hexdigest()
        if expected_fingerprint != presented_fingerprint:
            return False, 'HTTPS endpoint presented a different certificate.'
        return True, ''

    async def update_mapped_credentials(self) -> tuple[bool, str]:  # noqa: C901, PLR0912, PLR0915
        """Issue/renew enabled mapped Application Credentials and verify each slot independently."""
        from devices.models import GdsPushCertificateMapping  # noqa: PLC0415

        mappings = await sync_to_async(
            lambda: list(
                GdsPushCertificateMapping.objects.filter(device=self.device, enabled=True)
                .select_related('issued_credential__credential__certificate', 'profile_override')
                .order_by('certificate_group_name', 'certificate_type_name')
            )
        )()
        if not mappings:
            return True, 'No enabled Application Credential mappings'

        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        threshold_days = getattr(config, 'opc_gds_push_renewal_threshold_days', 30) or 0
        renewal_interval_hours = getattr(config, 'opc_gds_push_renewal_interval', 168) or 168
        now = dt.datetime.now(dt.UTC)
        pending: list[tuple[Any, ua.NodeId, bytes]] = []
        messages: list[str] = []
        had_failure = False
        client = await self._create_secure_client()

        async with client:
            await self._read_server_capabilities(client)
            self._apply_changes_required = False
            groups = await self._discover_certificate_groups(client, application_only=False)
            group_cache: dict[ua.NodeId, dict[ua.NodeId, bytes] | None] = {}
            group_trustlist_ok: dict[str, bool] = {}
            mapped_current_by_group: dict[str, ua.TrustListDataType | None] = {}
            mapped_effective_by_group: dict[str, ua.TrustListDataType] = {}
            desired = await self._build_trustlist_for_server()
            written_groups: set[str] = set()

            for mapping in mappings:
                group = self._mapping_group(mapping, groups)
                if group is None:
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.FAILED,
                        'The mapped certificate group was not discovered.',
                    )
                    messages.append(f'✗ {mapping.certificate_group_name}')
                    continue
                certificate_type = self._mapping_type(mapping, group)
                if certificate_type is None:
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.FAILED,
                        'The mapped certificate type is not advertised by the certificate group.',
                    )
                    messages.append(f'✗ {mapping.certificate_type_name}')
                    continue
                if group.get('is_application') and certificate_type == group.get('certificate_type_id'):
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.FAILED,
                        'The management certificate slot is handled by the existing GDS Push workflow.',
                    )
                    messages.append(f'✗ {mapping.certificate_type_name}')
                    continue

                mapped_certificate = mapping.issued_credential.credential.certificate
                mapped_certificate_status = (
                    await sync_to_async(lambda cert=mapped_certificate: cert.certificate_status)()
                    if mapped_certificate is not None
                    else None
                )
                if mapped_certificate is None or mapped_certificate_status != mapped_certificate.CertificateStatus.OK:
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.FAILED,
                        'The mapped Application Credential certificate is missing, expired or revoked.',
                    )
                    messages.append(f'✗ {mapping.certificate_type_name}')
                    continue

                group_key = str(group['node_id'])
                if group_key not in written_groups:
                    written_groups.add(group_key)
                    group_trustlist_ok[group_key] = True
                    try:
                        trustlist_node = await group['group_node'].get_child('TrustList')
                    except Exception:  # noqa: BLE001
                        self.logger.debug('No TrustList for mapped group %s', group['name'])
                    else:
                        current_list = await self._read_trustlist(trustlist_node)
                        effective = self._effective_trustlist(current_list, desired, group['name'])
                        mapped_current_by_group[group['name']] = current_list
                        mapped_effective_by_group[group['name']] = effective
                        if not self._trustlists_equal(current_list, effective):
                            group_trustlist_ok[group_key] = await self._write_trustlist(
                                trustlist_node, effective, defer_apply=True
                            )
                if not group_trustlist_ok.get(group_key, True):
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.FAILED,
                        'The mapped certificate group TrustList could not be updated.',
                    )
                    messages.append(f'✗ {mapping.certificate_group_name}')
                    continue

                type_identifier = self._node_id_int(certificate_type)
                https_url = getattr(config, 'opc_gds_push_https_endpoint_url', '') or ''
                if group['node_id'] not in group_cache:
                    group_cache[group['node_id']] = await self._read_group_certificates(client, group['node_id'])
                current_certificates = group_cache[group['node_id']]
                if current_certificates is None:
                    last_deployed = mapping.last_deployed_at
                    if last_deployed is not None and now - last_deployed < dt.timedelta(hours=renewal_interval_hours):
                        had_failure = True
                        await self._record_mapping_status(
                            mapping,
                            GdsPushCertificateMapping.DeploymentStatus.UNVERIFIED,
                            'Certificate inventory is unavailable; the recent deployment was not reissued.',
                            mapping.last_certificate_fingerprint,
                        )
                        continue
                    due = True
                else:
                    current_der = current_certificates.get(certificate_type)
                    due = True
                    if current_der is not None and threshold_days > 0:
                        try:
                            current_cert = x509.load_der_x509_certificate(bytes(current_der))
                            due = current_cert.not_valid_after_utc <= now + dt.timedelta(days=threshold_days)
                        except ValueError:
                            due = True
                    if not due:
                        status = GdsPushCertificateMapping.DeploymentStatus.DEPLOYED
                        status_message = 'Current mapped certificate is within its renewal threshold.'
                        if (
                            current_der is not None
                            and https_url
                            and type_identifier in CertificateTypes.TLS_SERVER_TYPE_IDS
                        ):
                            ok, error = await asyncio.to_thread(
                                self._verify_https_endpoint, https_url, bytes(current_der)
                            )
                            if not ok:
                                status = GdsPushCertificateMapping.DeploymentStatus.UNVERIFIED
                                status_message = error
                                had_failure = True
                        await self._record_mapping_status(
                            mapping,
                            status,
                            status_message,
                            hashlib.sha256(bytes(current_der)).hexdigest() if current_der is not None else '',
                        )
                        continue

                profile = await self._mapping_profile(mapping)
                if profile is None or type_identifier is None:
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.FAILED,
                        'No usable certificate profile or certificate type.',
                    )
                    continue
                domain = await sync_to_async(lambda: self.device.domain)()
                allowed = await sync_to_async(domain.get_allowed_cert_profile_names)() if domain is not None else set()
                if profile.unique_name not in allowed:
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.FAILED,
                        f'Certificate profile "{profile.unique_name}" is not enabled for the domain.',
                    )
                    continue
                try:
                    self.validate_profile_for_certificate_type(profile, type_identifier)
                except GdsPushError as e:
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.FAILED,
                        str(e),
                    )
                    continue

                identity_der = None
                require_identity = self.is_opcua_application_type(type_identifier)
                if require_identity:
                    credential = await sync_to_async(lambda m=mapping: m.issued_credential)()
                    certificate_model = await sync_to_async(lambda c=credential: c.credential.certificate)()
                    if certificate_model is not None:
                        identity_cert = await sync_to_async(certificate_model.get_certificate_serializer().as_crypto)()
                        identity_der = identity_cert.public_bytes(serialization.Encoding.DER)

                success, cert_bytes, _chain = await self._update_single_certificate(
                    client,
                    group['node_id'],
                    certificate_type,
                    regenerate_private_key=False,
                    defer_apply=True,
                    profile_name=profile.unique_name,
                    require_opcua_identity=require_identity,
                    identity_certificate_der=identity_der,
                )
                if not success or cert_bytes is None:
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.FAILED,
                        'Certificate issuance or upload failed for the mapped slot.',
                    )
                    messages.append(f'✗ {mapping.certificate_group_name}')
                    continue
                fingerprint = hashlib.sha256(cert_bytes).hexdigest()
                pending.append((mapping, certificate_type, cert_bytes))
                await self._record_mapping_status(
                    mapping,
                    GdsPushCertificateMapping.DeploymentStatus.PENDING,
                    'Certificate staged; waiting for ApplyChanges.',
                    fingerprint,
                )
                from pki.models import CertificateModel, IssuedCredentialModel  # noqa: PLC0415

                certificate_model = await sync_to_async(CertificateModel.get_cert_by_sha256_fingerprint)(fingerprint)
                if certificate_model is not None:
                    issued_credential = await sync_to_async(
                        lambda cm=certificate_model: (
                            IssuedCredentialModel.objects.filter(credential__certificate=cm)
                            .order_by('-created_at')
                            .first()
                        )
                    )()
                    if issued_credential is not None:
                        await sync_to_async(
                            lambda cid=issued_credential.pk, mid=mapping.pk: GdsPushCertificateMapping.objects.filter(
                                pk=mid
                            ).update(last_issued_credential_id=cid, issued_credential_id=cid)
                        )()
                messages.append(f'✓ {mapping.certificate_group_name}')

            if self._apply_changes_required:
                await self._apply_changes(client)

        if not pending and not mapped_effective_by_group:
            return (
                not had_failure,
                f'Mapped credentials: {", ".join(messages) if messages else "nothing to do"}',
            )

        verify_client = await self._create_secure_client()
        async with verify_client:
            verify_groups = await self._discover_certificate_groups(verify_client, application_only=False)
            for mapping, certificate_type, expected_der in pending:
                type_identifier = self._node_id_int(certificate_type)
                group = self._mapping_group(mapping, verify_groups)
                if group is None:
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.UNVERIFIED,
                        'Certificate was applied but the group is missing after reconnect.',
                        hashlib.sha256(expected_der).hexdigest(),
                    )
                    continue
                current_certificates = await self._read_group_certificates(verify_client, group['node_id'])
                actual_der = current_certificates.get(certificate_type) if current_certificates is not None else None
                if (
                    actual_der is None
                    or hashlib.sha256(bytes(actual_der)).digest() != hashlib.sha256(expected_der).digest()
                ):
                    had_failure = True
                    await self._record_mapping_status(
                        mapping,
                        GdsPushCertificateMapping.DeploymentStatus.UNVERIFIED,
                        'Certificate was applied but the mapped slot does not match the expected fingerprint.',
                        hashlib.sha256(expected_der).hexdigest(),
                    )
                    continue
                if https_url and type_identifier in CertificateTypes.TLS_SERVER_TYPE_IDS:
                    ok, error = await asyncio.to_thread(self._verify_https_endpoint, https_url, expected_der)
                    if not ok:
                        had_failure = True
                        await self._record_mapping_status(
                            mapping,
                            GdsPushCertificateMapping.DeploymentStatus.UNVERIFIED,
                            error,
                            hashlib.sha256(expected_der).hexdigest(),
                        )
                        continue
                await self._record_mapping_status(
                    mapping,
                    GdsPushCertificateMapping.DeploymentStatus.DEPLOYED,
                    'Certificate deployed and verified.',
                    hashlib.sha256(expected_der).hexdigest(),
                )

            if mapped_effective_by_group:
                trustlists_verified, trustlist_error = await self._verify_trustlist_deployment(
                    mapped_effective_by_group,
                    client=verify_client,
                    application_only=False,
                )
                if trustlists_verified:
                    await self._refresh_managed_state()
                    state_by_group = self._compute_managed_state(
                        mapped_current_by_group,
                        dict.fromkeys(mapped_effective_by_group, desired),
                        adopt_all=self._trustlist_mode() == 'authoritative',
                    )
                    await self._record_managed_trustlist_state(state_by_group)
                else:
                    had_failure = True
                    self.logger.warning(
                        'Mapped TrustList verification failed for device %s: %s',
                        self.device.pk,
                        trustlist_error,
                    )

        return not had_failure, f'Mapped credentials: {", ".join(messages)}'

    async def read_configuration_file(self, configuration_node: Any) -> tuple[bool, str, bytes]:
        """Read a ConfigurationFile object (Part 12 §7.8.5) from an application configuration."""
        file_handle = None
        try:
            client = await self._create_secure_client()
            async with client:
                file_node = await configuration_node.get_child('ConfigurationFile')
                open_method = await file_node.get_child('Open')
                file_handle = await file_node.call_method(
                    open_method.nodeid, ua.Variant(int(ua.OpenFileMode.Read), ua.VariantType.Byte)
                )
                read_method = await file_node.get_child('Read')
                chunks = []
                while True:
                    chunk = await file_node.call_method(
                        read_method.nodeid,
                        ua.Variant(file_handle, ua.VariantType.UInt32),
                        ua.Variant(self._effective_chunk_size(8192), ua.VariantType.Int32),
                    )
                    if not chunk:
                        break
                    chunks.append(bytes(chunk))
        except Exception as e:  # noqa: BLE001
            return False, self._status_error(e, 'ConfigurationFile read'), b''
        finally:
            if file_handle is not None:
                with contextlib.suppress(Exception):
                    close_method = await file_node.get_child('Close')
                    await file_node.call_method(close_method.nodeid, ua.Variant(file_handle, ua.VariantType.UInt32))
        return True, 'Configuration file read', b''.join(chunks)

    async def update_configuration_file(
        self,
        configuration_node: Any,
        configuration: bytes,
        configuration_version: Any,
        update_targets: list[Any],
    ) -> tuple[bool, str]:
        """Write and apply a ConfigurationFile; confirmation is a separate reconnect-safe step."""
        file_handle = None
        update_id: Any = None
        try:
            client = await self._create_secure_client()
            async with client:
                file_node = await configuration_node.get_child('ConfigurationFile')
                open_method = await file_node.get_child('Open')
                file_handle = await file_node.call_method(
                    open_method.nodeid,
                    ua.Variant(int(ua.OpenFileMode.Write | ua.OpenFileMode.EraseExisting), ua.VariantType.Byte),
                )
                write_method = await file_node.get_child('Write')
                chunk_size = self._effective_chunk_size(1024)
                for offset in range(0, len(configuration), chunk_size):
                    await file_node.call_method(
                        write_method.nodeid,
                        ua.Variant(file_handle, ua.VariantType.UInt32),
                        ua.Variant(configuration[offset : offset + chunk_size], ua.VariantType.ByteString),
                    )
                close_method = await file_node.get_child('CloseAndUpdate')
                update_id = await file_node.call_method(
                    close_method.nodeid,
                    ua.Variant(file_handle, ua.VariantType.UInt32),
                    configuration_version,
                    update_targets,
                )
                file_handle = None
        except Exception as e:  # noqa: BLE001
            return False, self._status_error(e, 'ConfigurationFile update')
        finally:
            if file_handle is not None:
                with contextlib.suppress(Exception):
                    close_method = await file_node.get_child('Close')
                    await file_node.call_method(close_method.nodeid, ua.Variant(file_handle, ua.VariantType.UInt32))
        if update_id:
            return (
                True,
                f'Configuration file updated; reconnect and call ConfirmUpdate with update id {update_id!r}.',
            )
        return True, 'Configuration file updated'

    async def confirm_configuration_update(self, configuration_node: Any, update_id: Any) -> tuple[bool, str]:
        """Confirm a previously applied ConfigurationFile update after reconnect."""
        try:
            client = await self._create_secure_client()
            async with client:
                file_node = await configuration_node.get_child('ConfigurationFile')
                confirm_method = await file_node.get_child('ConfirmUpdate')
                await file_node.call_method(confirm_method.nodeid, update_id)
        except Exception as e:  # noqa: BLE001
            return False, self._status_error(e, 'ConfigurationFile ConfirmUpdate')
        return True, 'Configuration update confirmed'

    async def discover_managed_applications(self) -> tuple[bool, str, list[dict[str, Any]]]:
        """Discover ApplicationConfigurationType instances under the Resources/ManagedApplications folder."""
        applications: list[dict[str, Any]] = []
        try:
            client = await self._create_secure_client()
            async with client:
                await self._read_server_capabilities(client)
                folder = None
                for child in await client.nodes.objects.get_children():
                    try:
                        name = (await child.read_browse_name()).Name
                    except Exception:  # noqa: BLE001, S112
                        continue
                    if name == 'ManagedApplications':
                        folder = child
                        break
                    if name == 'Resources':
                        with contextlib.suppress(Exception):
                            folder = await child.get_child('ManagedApplications')
                if folder is None:
                    return True, 'No ManagedApplications folder advertised', []
                for application_node in await folder.get_children():
                    try:
                        browse_name = (await application_node.read_browse_name()).Name
                        application_uri = None
                        with contextlib.suppress(Exception):
                            application_uri = await (await application_node.get_child('ApplicationUri')).read_value()
                        enabled = None
                        with contextlib.suppress(Exception):
                            enabled = await (await application_node.get_child('Enabled')).read_value()
                        groups = await self._discover_certificate_groups(
                            client, application_only=False, configuration_node=application_node
                        )
                    except Exception as e:  # noqa: BLE001
                        self.logger.warning('Could not read managed application %s: %s', application_node, e)
                        continue
                    applications.append(
                        {
                            'name': browse_name,
                            'application_uri': str(application_uri or ''),
                            'enabled': bool(enabled) if enabled is not None else None,
                            'groups': [
                                {
                                    'node_id': group['node_id'].to_string(),
                                    'name': group['name'],
                                    'is_application': group.get('is_application', False),
                                    'certificate_types': [
                                        type_id.to_string() for type_id in group.get('certificate_types') or []
                                    ],
                                }
                                for group in groups
                            ],
                        }
                    )
        except Exception as e:
            self.logger.exception('Failed to discover managed applications')
            return False, self._status_error(e, 'ManagedApplications discovery'), []
        return True, f'Discovered {len(applications)} managed application(s)', applications

    async def refresh_certificate_groups(self) -> tuple[bool, str, list[dict[str, Any]]]:
        """Discover all certificate groups and persist a JSON-safe description for mappings."""
        groups: list[dict[str, Any]] = []
        try:
            client = await self._create_secure_client()
            async with client:
                await self._read_server_capabilities(client)
                discovered = await self._discover_certificate_groups(client, application_only=False)
        except Exception as e:
            self.logger.exception('Failed to discover certificate groups')
            return False, self._status_error(e, 'Certificate group discovery'), []

        for group in discovered:
            group_types = []
            for type_id in group.get('certificate_types') or []:
                type_identifier = self._node_id_int(type_id)
                if type_identifier is None:
                    continue
                group_types.append(
                    {
                        'id': type_id.to_string(),
                        'identifier': type_identifier,
                        'name': self.certificate_type_name(type_identifier),
                        'default_profile': self.default_profile_for_type_id(type_identifier),
                    }
                )
            groups.append(
                {
                    'node_id': group['node_id'].to_string(),
                    'name': group['name'],
                    'purpose': str(group.get('purpose') or ''),
                    'is_application': bool(group.get('is_application')),
                    'managed_type_id': (
                        group['certificate_type_id'].to_string() if group.get('certificate_type_id') is not None else ''
                    ),
                    'certificate_types': group_types,
                }
            )

        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        if config is not None:
            await sync_to_async(
                lambda: type(config).objects.filter(pk=config.pk).update(opc_gds_push_certificate_groups=groups)
            )()
        return True, f'Discovered {len(groups)} certificate group(s)', groups

    async def refresh_certificate_inventory(self) -> tuple[bool, str, dict[str, Any]]:
        """Read the server's certificate groups, trust lists and rejected certificates."""
        inventory: dict[str, Any] = {
            'certificate_groups': [],
            'trust_lists': [],
            'rejected': [],
            'capabilities': {},
            'server_time': None,
            'time_skew_seconds': None,
        }
        try:
            client = await self._create_secure_client()
            async with client:
                capabilities = await self._read_server_capabilities(client)
                inventory['capabilities'] = {name: str(value) for name, value in capabilities.items()}
                try:
                    server_time = await client.get_node('ns=0;i=2258').read_value()
                except Exception as e:  # noqa: BLE001
                    self.logger.debug('ServerStatus.CurrentTime unavailable: %s', e)
                else:
                    if isinstance(server_time, dt.datetime):
                        now = dt.datetime.now(dt.UTC)
                        comparable = (
                            server_time.replace(tzinfo=dt.UTC)
                            if server_time.tzinfo is None
                            else server_time.astimezone(dt.UTC)
                        )
                        inventory['server_time'] = comparable.isoformat()
                        inventory['time_skew_seconds'] = round((comparable - now).total_seconds(), 3)
                        if abs(inventory['time_skew_seconds']) > 60:  # noqa: PLR2004
                            self.logger.warning(
                                'Server clock differs from Trustpoint by %.1f seconds',
                                inventory['time_skew_seconds'],
                            )

                for group in await self._discover_certificate_groups(client):
                    inventory['certificate_groups'].append(
                        {
                            'name': group['name'],
                            'certificate_type': str(group.get('certificate_type_id') or ''),
                            'inventory_known': group.get('certificate_inventory_known', True),
                            'unpermitted_certificate_types': [
                                str(type_id) for type_id in (group.get('unpermitted_certificate_types') or [])
                            ],
                            'certificates': [
                                {'type': str(type_id), **self._describe_certificate(der)}
                                for type_id, der in (group.get('current_certificates') or {}).items()
                            ],
                        }
                    )

                for node_info in await self._discover_trustlist_nodes(client):
                    try:
                        trustlist = await self._read_trustlist(node_info['trustlist_node'])
                    except GdsPushError as e:
                        self.logger.warning('Could not read TrustList %s for inventory: %s', node_info['group_name'], e)
                        inventory['trust_lists'].append(
                            {
                                'group': node_info['group_name'],
                                'certificates': 0,
                                'crls': 0,
                                'error': str(e),
                            }
                        )
                        continue
                    inventory['trust_lists'].append(
                        {
                            'group': node_info['group_name'],
                            'certificates': len(trustlist.TrustedCertificates or [])
                            + len(trustlist.IssuerCertificates or []),
                            'crls': len(trustlist.TrustedCrls or []) + len(trustlist.IssuerCrls or []),
                        }
                    )

                inventory['rejected'] = [
                    self._describe_certificate(der) for der in await self._read_rejected_certificates(client)
                ]
        except Exception as e:
            self.logger.exception('Failed to read certificate inventory')
            return False, self._status_error(e, 'Certificate inventory'), {}

        self.logger.info('Read certificate inventory from server')
        return True, 'Certificate inventory read from server', inventory

    async def _generate_server_key_and_csr(  # noqa: C901, PLR0912, PLR0915
        self, certificate_type_id: ua.NodeId
    ) -> tuple[bytes, Any]:
        """Generate a key and CSR locally when the server cannot generate a key."""
        type_identifier = certificate_type_id.Identifier if isinstance(certificate_type_id, ua.NodeId) else None
        security_config = await self._get_security_config()
        key: Any
        if type_identifier == CertificateTypes.ECC_NIST_P256_TYPE_ID:
            key = ec.generate_private_key(ec.SECP256R1())
        elif type_identifier == CertificateTypes.ECC_NIST_P384_TYPE_ID:
            key = ec.generate_private_key(ec.SECP384R1())
        elif type_identifier == CertificateTypes.ECC_BRAINPOOL_P256_TYPE_ID:
            key = ec.generate_private_key(ec.BrainpoolP256R1())
        elif type_identifier == CertificateTypes.ECC_BRAINPOOL_P384_TYPE_ID:
            key = ec.generate_private_key(ec.BrainpoolP384R1())
        elif type_identifier in {
            CertificateTypes.ECC_CURVE25519_TYPE_ID,
            CertificateTypes.ECC_CURVE448_TYPE_ID,
        }:
            msg = 'Locally generated Curve25519/Curve448 keys are not supported for OPC UA certificates.'
            self._raise_gds_push_error(msg)
        elif type_identifier in {
            CertificateTypes.ECC_APPLICATION_TYPE_ID,
            CertificateTypes.APPLICATION_CERTIFICATE.Identifier,
        }:
            curve = self._select_permitted_ecc_curve(security_config)
            curve_class = curve.curve if curve is not None else None
            if (
                type_identifier == CertificateTypes.APPLICATION_CERTIFICATE.Identifier
                and security_config.rsa_minimum_key_size is not None
            ):
                key = rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=max(2048, security_config.rsa_minimum_key_size),
                )
            elif curve_class is not None:
                key = ec.generate_private_key(curve_class())
            elif type_identifier == CertificateTypes.ECC_APPLICATION_TYPE_ID:
                msg = 'SecurityConfig permits no ECC curve for a locally generated OPC UA key.'
                self._raise_gds_push_error(msg)
            else:
                msg = 'SecurityConfig permits neither RSA nor ECC for a locally generated OPC UA key.'
                self._raise_gds_push_error(msg)
        else:
            minimum = security_config.rsa_minimum_key_size
            if minimum is None:
                msg = 'SecurityConfig does not permit RSA, but the selected certificate type requires it.'
                self._raise_gds_push_error(msg)
            key = rsa.generate_private_key(public_exponent=65537, key_size=max(2048, minimum or 0))
        common_name = self.device.common_name or 'trustpoint-managed-server'
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        application_uri = f'urn:trustpoint:opcua:{getattr(self.device, "rfc_4122_uuid", common_name)}'
        san_values: list[x509.GeneralName] = [x509.UniformResourceIdentifier(application_uri)]
        if self.device.ip_address:
            with contextlib.suppress(ValueError):
                san_values.append(x509.IPAddress(ipaddress.ip_address(self.device.ip_address)))
        if common_name:
            san_values.append(x509.DNSName(common_name))

        if self.server_truststore is not None:
            try:
                current = x509.load_der_x509_certificate(await self._get_server_certificate())
            except GdsPushError:
                current = None
            if current is not None:
                subject = current.subject
                try:
                    san = current.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                except x509.ExtensionNotFound:
                    pass
                else:
                    san_values = list(san)

        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(subject)
            .add_extension(x509.SubjectAlternativeName(san_values), critical=False)
            .sign(key, hashes.SHA256())
        )
        return csr.public_bytes(serialization.Encoding.DER), key

    def _encode_private_key(self, key: Any, certificate_der: bytes) -> tuple[str, bytes]:
        """Encode a generated private key in a format advertised by the server."""
        formats = {str(value).upper() for value in (self._capabilities.get('SupportedPrivateKeyFormats') or [])}
        if 'PFX' in formats:
            certificate = x509.load_der_x509_certificate(certificate_der)
            encoded = pkcs12.serialize_key_and_certificates(
                None,
                key,
                certificate,
                None,
                serialization.NoEncryption(),
            )
            return 'PFX', encoded
        if 'PEM' in formats:
            encoded = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            return 'PEM', encoded
        if 'PKCS8' in formats:
            encoded = key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            return 'PKCS8', encoded
        msg = 'Server advertises no supported private key format (PEM, PFX or PKCS8).'
        raise GdsPushError(msg)

    async def _update_single_certificate(  # noqa: C901, PLR0912, PLR0913, PLR0915
        self,
        client: Client,
        certificate_group_id: ua.NodeId,
        certificate_type_id: ua.NodeId | None = None,
        *,
        regenerate_private_key: bool = False,
        defer_apply: bool = False,
        profile_name: str = 'opc_ua',
        require_opcua_identity: bool = True,
        identity_certificate_der: bytes | None = None,
    ) -> tuple[bool, bytes | None, list[bytes] | None]:
        """Update certificate for a single certificate group.

        Args:
            client: Connected OPC UA client.
            certificate_group_id: NodeId of the certificate group.
            certificate_type_id: NodeId of certificate type.
            regenerate_private_key: Ask the server for a new key pair instead of reusing its key.
            defer_apply: Mark the transaction for a single ApplyChanges by the caller.
            profile_name: Certificate profile used for issuance.
            require_opcua_identity: Enforce OPC UA identity continuity for application certificates.
            identity_certificate_der: Identity certificate to compare the CSR against.

        Returns:
            Tuple of (success: bool, certificate: bytes | None, issuer_chain: list[bytes] | None).
        """
        if certificate_type_id is None:
            certificate_type_id = CertificateTypes.APPLICATION_CERTIFICATE

        try:
            server_node = client.get_node('ns=0;i=2253')
            server_config = await server_node.get_child('ServerConfiguration')

            # A repeated CreateSigningRequest discards a pending server-generated key
            # (Part 12 §7.10.10), so the task retry wrapper must not restart this stage.
            self._certificate_mutation_started = True

            # Step 1: CreateSigningRequest
            create_signing_request = await server_config.get_child('CreateSigningRequest')

            # Section 7.10.10: the nonce is required only when a new key is generated.
            nonce = os.urandom(32) if regenerate_private_key else b''
            generated_key = None
            try:
                csr = await server_config.call_method(
                    create_signing_request.nodeid,
                    certificate_group_id,
                    certificate_type_id,
                    '',  # subjectName must be an encoded String; None is rejected by some servers
                    regenerate_private_key,
                    nonce,
                )
            except Exception as e:
                code = getattr(e, 'code', None)
                if code == StatusCodes.BadInvalidState:
                    msg = (
                        'The server reported a transient invalid state while creating the CSR. '
                        'No external key was generated; retry after the server leaves that state.'
                    )
                    raise GdsPushError(msg) from e
                if code != StatusCodes.BadNotSupported:
                    raise
                if self._capabilities.get('HasSecureElement'):
                    msg = (
                        'The server uses a secure element and did not create the CSR. '
                        'Trustpoint will not replace a hardware-backed key with an imported key.'
                    )
                    raise GdsPushError(msg) from e
                if not (self._capabilities.get('SupportedPrivateKeyFormats') or []):
                    raise
                self.logger.warning(
                    'Server cannot generate a private key; generating one in Trustpoint and uploading it'
                )
                csr, generated_key = await self._generate_server_key_and_csr(certificate_type_id)
            self.logger.info('CSR generated (%d bytes)', len(csr))

            # Step 2: Sign the CSR
            self.logger.info('Signing CSR with domain issuing CA')
            try:
                signed_cert, issuer_chain, _ = await self._sign_csr(
                    csr,
                    expect_new_key=regenerate_private_key or generated_key is not None,
                    profile_name=profile_name,
                    require_opcua_identity=require_opcua_identity,
                    identity_certificate_der=identity_certificate_der,
                    certificate_type_id=certificate_type_id,
                )
            except GdsPushError as e:
                if (
                    generated_key is not None
                    or not regenerate_private_key
                    or 'ignored RegeneratePrivateKey' not in str(e)
                    or self._capabilities.get('HasSecureElement')
                    or not (self._capabilities.get('SupportedPrivateKeyFormats') or [])
                ):
                    raise
                self.logger.warning('Server ignored rollover; generating and uploading a new key')
                csr, generated_key = await self._generate_server_key_and_csr(certificate_type_id)
                signed_cert, issuer_chain, _ = await self._sign_csr(
                    csr,
                    expect_new_key=True,
                    profile_name=profile_name,
                    require_opcua_identity=require_opcua_identity,
                    identity_certificate_der=identity_certificate_der,
                    certificate_type_id=certificate_type_id,
                )

            # Step 3: UpdateCertificate
            self.logger.info('Uploading signed certificate via UpdateCertificate')
            update_certificate = await server_config.get_child('UpdateCertificate')

            key_format = ''
            key_bytes = b''
            if generated_key is not None:
                key_format, key_bytes = self._encode_private_key(generated_key, signed_cert)

            apply_changes_required = await server_config.call_method(
                update_certificate.nodeid,
                certificate_group_id,
                certificate_type_id,
                signed_cert,
                issuer_chain,
                key_format,
                key_bytes,
            )
            self.logger.info('Certificate uploaded, ApplyChanges required: %s', apply_changes_required)

            # Step 4: ApplyChanges if required
            if apply_changes_required:
                if defer_apply:
                    self._apply_changes_required = True
                else:
                    apply_changes = await server_config.get_child('ApplyChanges')
                    try:
                        await server_config.call_method(apply_changes.nodeid)
                    except Exception as e:
                        if not self._is_server_halted(e):
                            raise
                        self.logger.info('Server halted to apply certificate changes; reconnect required')

        except Exception:
            self.logger.exception('Failed to update certificate')
            return False, None, None
        else:
            return True, signed_cert, issuer_chain

    async def create_self_signed_certificate(  # noqa: PLR0913
        self,
        certificate_group_id: ua.NodeId,
        certificate_type_id: ua.NodeId,
        *,
        subject_name: str,
        dns_names: list[str],
        ip_addresses: list[str],
        lifetime_days: int = 365,
        key_size_bits: int = 0,
    ) -> tuple[bool, str, bytes | None]:
        """Create a self-signed certificate in an empty server certificate slot (Part 12 §7.10.6)."""
        try:
            client = await self._create_secure_client()
            async with client:
                await self._read_server_capabilities(client)
                server_node = client.get_node('ns=0;i=2253')
                server_config = await server_node.get_child('ServerConfiguration')
                method = await server_config.get_child('CreateSelfSignedCertificate')
                certificate = await server_config.call_method(
                    method.nodeid,
                    certificate_group_id,
                    certificate_type_id,
                    subject_name,
                    dns_names,
                    ip_addresses,
                    lifetime_days,
                    key_size_bits,
                )
                self._apply_changes_required = True
                await self._apply_changes(client)
        except Exception as e:
            self.logger.exception('Failed to create self-signed certificate')
            return False, self._status_error(e, 'CreateSelfSignedCertificate'), None
        if not isinstance(certificate, (bytes, bytearray)) or not certificate:
            return False, 'The server returned no self-signed certificate.', None
        return True, 'Self-signed certificate created and activated.', bytes(certificate)

    def _raise_gds_push_error(self, msg: str) -> NoReturn:
        """Raise a GdsPushError with the given message."""
        raise GdsPushError(msg)

    async def _sign_csr(  # noqa: C901, PLR0912, PLR0913, PLR0915
        self,
        csr_der: bytes,
        *,
        expect_new_key: bool = False,
        profile_name: str = 'opc_ua',
        require_opcua_identity: bool = True,
        identity_certificate_der: bytes | None = None,
        certificate_type_id: ua.NodeId | None = None,
    ) -> tuple[bytes, list[bytes], CertificateModel]:
        """Sign a Certificate Signing Request using the standardized certificate issuance workflow.

        This method uses the same CertificateIssueProcessor workflow as EST to ensure
        consistent certificate issuance across all protocols.

        Args:
            csr_der: DER-encoded CSR from OPC UA server.
            expect_new_key: Require the CSR to use a key different from the current certificate.
            profile_name: Trustpoint certificate profile to issue with.
            require_opcua_identity: Enforce OPC UA ApplicationUri/SAN continuity.
            identity_certificate_der: Certificate whose identity the CSR must preserve.
            certificate_type_id: OPC UA certificate type used for compatibility checks.

        Returns:
            Tuple of (signed certificate DER, issuer chain as list of DER certs, issued certificate model).

        Raises:
            GdsPushError: If signing fails.
        """
        try:
            csr = parse_csr(csr_der, encoding='der')
            if certificate_type_id is not None:
                type_identifier = self._node_id_int(certificate_type_id)
                if type_identifier is not None:
                    self.validate_csr_key_for_certificate_type(csr, type_identifier)

            self.logger.info('Signing CSR from OPC UA server: %s', csr.subject.rfc4514_string())

            device = await sync_to_async(lambda: self.device)()
            domain = await sync_to_async(lambda: device.domain)()
            if domain is None:
                msg = 'Device has no domain configured'
                self._raise_gds_push_error(msg)
            issuing_ca = await self._issuing_ca_for_certificate()
            issuance_domain = copy.copy(domain)
            issuance_domain.issuing_ca = issuing_ca

            context = await sync_to_async(BaseCertificateRequestContext)(
                device=device,
                domain=issuance_domain,
                cert_requested=csr,
                cert_profile_str=profile_name,
                protocol='opc_gds_push',
                operation='update_certificate',
            )

            if not context.domain:
                msg = 'Device has no domain configured'
                self._raise_gds_push_error(msg)

            domain = context.domain

            certificate_profile_model = await sync_to_async(domain.get_allowed_cert_profile)(profile_name)
            if not certificate_profile_model:
                msg = f'Certificate profile "{profile_name}" not found or not allowed for domain "{domain.unique_name}"'
                self._raise_gds_push_error(msg)

            context.certificate_profile_model = certificate_profile_model
            if certificate_type_id is not None:
                type_identifier = self._node_id_int(certificate_type_id)
                if type_identifier is not None:
                    self.validate_profile_for_certificate_type(certificate_profile_model, type_identifier)

            if require_opcua_identity:
                await self._validate_csr_identity(
                    csr,
                    expect_new_key=expect_new_key,
                    current_certificate_der=identity_certificate_der,
                )

            await sync_to_async(ProfileValidator.validate)(context)

            processor = CertificateIssueProcessor()
            await sync_to_async(processor.process_operation)(context)

            if context.issued_certificate is None:
                msg = 'Certificate issuance failed: No certificate was issued'
                self._raise_gds_push_error(msg)

            issued_cert = context.issued_certificate
            csr_public_key = csr.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            issued_public_key = issued_cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            if csr_public_key != issued_public_key:
                msg = 'Issued certificate does not contain the public key from the validated CSR.'
                self._raise_gds_push_error(msg)
            _, policy = await self._get_cryptographic_policy()
            self._validate_issued_certificate_policy(issued_cert, policy)

            cert_der = issued_cert.public_bytes(serialization.Encoding.DER)

            self.logger.info('Certificate issued successfully (%d bytes)', len(cert_der))

            ca_chain = await self._build_ca_chain()
            issuer_chain = []

            for ca in ca_chain:
                ca_cert_model = await sync_to_async(lambda ca=ca: ca.ca_certificate_model)()
                ca_cert = await sync_to_async(ca_cert_model.get_certificate_serializer().as_crypto)()
                issuer_chain.append(ca_cert.public_bytes(encoding=serialization.Encoding.DER))

            self.logger.info('Issuer chain includes %d CA certificate(s)', len(issuer_chain))

        except Exception as e:
            msg = f'Failed to sign CSR: {e}'
            raise GdsPushError(msg) from e
        else:
            return cert_der, issuer_chain, context.issued_certificate  # type: ignore[return-value]

    async def _update_truststore_with_new_certificate(
        self,
        server_cert_der: bytes | list[bytes],
        issuer_chain: list[bytes],
        *,
        replaced_server_cert_ders: list[bytes] | None = None,
    ) -> None:
        """Update the server truststore with one or more newly issued server certificates."""
        if self.server_truststore is None:
            msg = 'No server truststore configured'
            raise GdsPushError(msg)
        server_certificates = list(server_cert_der) if isinstance(server_cert_der, list) else [server_cert_der]
        try:
            await sync_to_async(self._replace_truststore_certificates)(
                self.server_truststore,
                server_certificates,
                issuer_chain,
                replaced_server_cert_ders,
            )
        except Exception as e:
            msg = f'Failed to update truststore: {e}'
            raise GdsPushError(msg) from e

    @transaction.atomic
    def _replace_truststore_certificates(  # noqa: C901
        self,
        server_truststore: TruststoreModel,
        server_cert_ders: list[bytes],
        issuer_chain: list[bytes],
        replaced_server_cert_ders: list[bytes] | None = None,
    ) -> None:
        """Resolve every replacement before atomically revoking and replacing the old entries."""
        self.logger.info(
            'Updating truststore "%s" with %d server certificate(s) + %d CA cert(s)',
            server_truststore.unique_name,
            len(server_cert_ders),
            len(issuer_chain),
        )
        certificates = []
        for idx, certificate_der in enumerate([*server_cert_ders, *issuer_chain]):
            certificate = x509.load_der_x509_certificate(certificate_der)
            fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
            certificate_model = CertificateModel.get_cert_by_sha256_fingerprint(fingerprint)
            if certificate_model is None:
                label = 'Server' if idx < len(server_cert_ders) else 'CA'
                msg = f'{label} certificate not found in database (fingerprint: {fingerprint})'
                self._raise_gds_push_error(msg)
            certificates.append(certificate_model)

        domain = self.device.domain
        if domain is None:
            msg = 'Device has no domain'
            self._raise_gds_push_error(msg)
        ca = domain.issuing_ca

        replacement_ids = {certificate.pk for certificate in certificates}
        replaced_fingerprints = {
            hashlib.sha256(certificate_der).hexdigest() for certificate_der in (replaced_server_cert_ders or [])
        }
        old_orders = list(server_truststore.truststoreordermodel_set.select_related('certificate'))
        preserved_certificates = []
        for order in old_orders:
            old_certificate = order.certificate
            if old_certificate.pk in replacement_ids:
                continue
            try:
                old_cert_der = old_certificate.get_certificate_serializer().as_der()
                old_cert_crypto = x509.load_der_x509_certificate(old_cert_der)
            except Exception:  # noqa: BLE001
                old_cert_crypto = None
                old_cert_der = b''
            if old_cert_crypto is not None and self._is_ca_certificate(old_cert_crypto):
                continue
            old_fingerprint = hashlib.sha256(old_cert_der).hexdigest() if old_cert_der else ''
            # Only revoke what this run confirmed it replaced. An unknown/empty slot must not
            # revoke unrelated pins or another device's entry in a shared truststore.
            if old_fingerprint not in replaced_fingerprints:
                preserved_certificates.append(old_certificate)
                continue
            revoked = revoke_certificate(
                old_certificate,
                reason=RevokedCertificateModel.ReasonCode.SUPERSEDED,
                ca=ca,
            )
            if revoked:
                self.logger.info('Revoked old server certificate: %s', old_certificate.common_name)

        all_certificates = [*certificates, *preserved_certificates]
        server_truststore.truststoreordermodel_set.all().delete()
        for idx, certificate_model in enumerate(all_certificates):
            TruststoreOrderModel.objects.create(
                trust_store=server_truststore,
                certificate=certificate_model,
                order=idx,
            )
        self.logger.info(
            'Updated truststore "%s" with %d certificate(s)',
            server_truststore.unique_name,
            len(all_certificates),
        )
