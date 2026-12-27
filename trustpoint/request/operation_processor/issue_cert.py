# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Certificate issuance operation processor classes."""

import contextlib
import datetime as dt
import re
from typing import TYPE_CHECKING, cast, get_args
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from devices.secrets import secret_use

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:
    mldsa = None  # type: ignore[assignment]
from django.conf import settings
from django.db import transaction
from trustpoint_core.crypto_types import AllowedCertSignHashAlgos
from trustpoint_core.oid import SignatureSuite
from trustpoint_core.serializer import CredentialSerializer

from devices.issuer import CredentialSaver
from management.models import TlsSettings
from management.models.audit_log import AuditLog
from pki.models import CaModel, CertificateModel, IssuedCredentialModel, RemoteIssuedCredentialModel
from pki.models.ca_rollover import CaRolloverState
from pki.models.credential import CredentialModel
from pki.security_policy import resolve_issuer_signing_hash
from pki.services.ca_rollover import CaRolloverService
from pki.util.certificate_path import validate_issued_certificate_path
from pki.util.keys import is_supported_public_key
from pki.util.x509 import _unwrap_mldsa_managed_key, validate_certificate_signing_private_key
from request.clients.cmp_client import CmpClient, CmpClientError
from request.clients.est_client import EstClient
from request.message_builder.cmp import CmpMessageBuilder, CmpMessageBuilderError
from request.request_context import (
    BaseCertificateRequestContext,
    BaseCredentialRequestContext,
    BaseRequestContext,
    CmpCertificateRequestContext,
    EstCertificateRequestContext,
    HttpBaseRequestContext,
    ManualIssuanceMethod,
)
from request.security_hardening import (
    retire_bootstrap_credential_after_domain_identity,
    validate_upstream_issuance_result,
)
from trustpoint.logger import LoggerMixin

from .base import AbstractOperationProcessor

if TYPE_CHECKING:
    from django.http import HttpRequest

    from devices.models import DeviceModel
    from pki.models import CertificateProfileModel, TruststoreModel
    from pki.models.domain import DomainModel


def _as_authority_key_identifier_public_key(
    public_key: object,
) -> (
    dsa.DSAPublicKey
    | rsa.RSAPublicKey
    | ec.EllipticCurvePublicKey
    | ed25519.Ed25519PublicKey
    | ed448.Ed448PublicKey
    | object  # For ML-DSA public keys
):
    """Cast public key to a type supported by AuthorityKeyIdentifier.from_issuer_public_key()."""
    if isinstance(
        public_key,
        (
            dsa.DSAPublicKey,
            rsa.RSAPublicKey,
            ec.EllipticCurvePublicKey,
            ed25519.Ed25519PublicKey,
            ed448.Ed448PublicKey,
        ),
    ):
        return public_key

    # Check for ML-DSA keys
    if mldsa and isinstance(
        public_key,
        (
            mldsa.MLDSA44PublicKey,
            mldsa.MLDSA65PublicKey,
            mldsa.MLDSA87PublicKey,
        ),
    ):
        return public_key

    err_msg = f'Unsupported issuer public key type for AuthorityKeyIdentifier: {type(public_key)}.'
    raise TypeError(err_msg)


class CertificateIssueProcessor(AbstractOperationProcessor):
    """Operation processor for issuing certificates."""

    def process_operation(self, context: BaseRequestContext) -> None:
        """Reserve an authenticated credential even when called directly by workflow processing."""
        with secret_use(context):
            self._process_operation(context)

    def _process_operation(self, context: BaseRequestContext) -> None:
        """Process the certificate issuance operation.

        Routes to the appropriate certificate issuance processor based on the
        domain's issuing CA configuration (local, remote issuing CA, or remote RA).
        """
        if not isinstance(context, BaseCertificateRequestContext):
            exc_msg = 'Certificate issuance requires a subclass of BaseCertificateRequestContext.'
            raise TypeError(exc_msg)

        self._validate_domain_active(context)

        if context.domain and context.domain.issuing_ca:
            issuing_ca = context.domain.issuing_ca

            # Remote Issuing CAs
            if issuing_ca.ca_type == CaModel.CaTypeChoice.REMOTE_ISSUING_EST:
                processor: LocalCaCertificateIssueProcessor | RemoteCaCertificateIssueProcessor = (
                    LocalCaCertificateIssueProcessor()
                )
                return processor.process_operation(context)
            if issuing_ca.ca_type == CaModel.CaTypeChoice.REMOTE_ISSUING_CMP:
                processor = LocalCaCertificateIssueProcessor()
                return processor.process_operation(context)
            # Remote RAs - forward requests to remote CA via RA
            if issuing_ca.ca_type == CaModel.CaTypeChoice.REMOTE_EST_RA:
                processor = RemoteCaCertificateIssueProcessor(ca_type='est')
                return processor.process_operation(context)
            if issuing_ca.ca_type == CaModel.CaTypeChoice.REMOTE_CMP_RA:
                processor = RemoteCaCertificateIssueProcessor(ca_type='cmp')
                return processor.process_operation(context)
            # Local CAs
            processor = LocalCaCertificateIssueProcessor()
            return processor.process_operation(context)

        exc_msg = 'No suitable operation processor found for certificate issuance.'
        raise ValueError(exc_msg)

    @staticmethod
    def _validate_domain_active(context: BaseCertificateRequestContext) -> None:
        """Reject disabled domains for shared and direct issuance calls."""
        if context.domain is not None and not context.domain.is_active:
            exc_msg = f'Cannot issue certificate: Domain "{context.domain.unique_name}" is currently disabled.'
            raise ValueError(exc_msg)

    @staticmethod
    def _get_credential_type_for_template(
        context: BaseCertificateRequestContext,
    ) -> tuple[IssuedCredentialModel.IssuedCredentialType, 'CertificateProfileModel']:
        """Map certificate template to issued credential type."""
        if context.certificate_profile_model is None:
            exc_msg = 'Certificate profile model is required but not set in context.'
            raise ValueError(exc_msg)

        profile = context.certificate_profile_model

        domain_cred_profile_name = 'domain_credential'
        if context.domain is not None:
            domain_cred_profile_name = context.domain.get_domain_credential_profile_name()

        if context.certificate_profile_model.unique_name == domain_cred_profile_name:
            return (IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL, profile)

        return (IssuedCredentialModel.IssuedCredentialType.APPLICATION_CREDENTIAL, profile)


class LocalCaCertificateIssueProcessor(CertificateIssueProcessor, LoggerMixin):
    """Operation processor for issuing certificates via a local CA."""

    def _get_crl_distribution_point_url(self, context: BaseRequestContext, ca_id: int) -> str:
        """Get the CRL distribution point URL for this Issuing CA.

        Returns:
            str: The CRL distribution point URL.
        """
        request: HttpRequest | None = None
        if isinstance(context, HttpBaseRequestContext):
            request = context.raw_message

        host = next(
            (value for value in getattr(settings, 'TP_TLS_PUBLIC_HOSTS', ()) if isinstance(value, str) and value),
            '',
        )
        if not host and request is not None:
            with contextlib.suppress(Exception):
                host = urlsplit(f'//{request.get_host()}').hostname or ''
        if not host:
            host = TlsSettings.get_first_ipv4_address()
        if ':' in host and not host.startswith('['):
            host = f'[{host}]'

        http_port = settings.TP_HTTP_PORT or '80'
        port_str = f':{http_port}' if http_port != '80' else ''
        return f'http://{host}{port_str}/crl/{ca_id}'

    def _save_credential(
        self, context: BaseCertificateRequestContext, signed_cert: x509.Certificate, issuing_credential: CredentialModel
    ) -> None:
        """Save the issued credential to the database and associate it with the device."""
        context.domain = cast('DomainModel', context.domain)
        context.device = cast('DeviceModel', context.device)
        common_names = signed_cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        cn = common_names[0].value if common_names else '(no CN set)'
        common_name = cn.decode() if isinstance(cn, bytes) else cn
        credential_type, profile = self._get_credential_type_for_template(context)
        saver = CredentialSaver(device=context.device, domain=context.domain)
        if isinstance(context, BaseCredentialRequestContext) and context.private_key:
            # standard issued credential with keypair generated by Trustpoint - save the private key along with the cert
            credential = CredentialSerializer(
                private_key=context.private_key.as_crypto(),
                certificate=signed_cert,
                additional_certificates=[
                    issuing_credential.get_certificate(),
                    *issuing_credential.get_certificate_chain(),
                ],
            )
            issued_credential = saver.save_credential(
                credential,
                common_name,
                credential_type,
                profile,
            )
        else:  # keyless credential - standard for EST and CMP requests
            issued_credential = saver.save_keyless_credential(
                signed_cert,
                [
                    issuing_credential.get_certificate(),
                    *issuing_credential.get_certificate_chain(),
                ],
                common_name,
                credential_type,
                profile,
                replace_existing=context.client_certificate is not None,
                replace_certificate=context.client_certificate,
            )

        if isinstance(context, BaseCredentialRequestContext):
            context.issued_credential = issued_credential

        context.issued_certificate = signed_cert
        context.issued_certificate_chain = [
            issuing_credential.get_certificate(),
            *issuing_credential.get_certificate_chain(),
        ]

        domain_name = context.domain.unique_name if context.domain else 'unknown'
        device_name = context.device.common_name if context.device else 'unknown'
        protocol = context.protocol if hasattr(context, 'protocol') else 'unknown'
        audit_details: dict[str, object] = {}
        if isinstance(context, BaseCredentialRequestContext) and context.manual_issuance_method is not None:
            method = ManualIssuanceMethod(context.manual_issuance_method)
            issued_credential_id = context.issued_credential.pk if context.issued_credential else None
            audit_details = {
                'manual_issuance_method': method.name,
                'issued_credential_id': issued_credential_id,
            }
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.CREDENTIAL_ISSUED,
            target=context.device,
            target_display=f'Device: {device_name} | Domain: {domain_name} | Protocol: {protocol}',
            actor=context.actor,
            details=audit_details,
        )

    def process_operation(self, context: BaseRequestContext) -> None:  # noqa: C901, PLR0912, PLR0915 - Core pipeline orchestration requires multiple validation and conditional paths
        """Process the certificate issuance operation."""
        if not isinstance(context, BaseCertificateRequestContext):
            exc_msg = 'Certificate issuance requires a subclass of BaseCertificateRequestContext.'
            raise TypeError(exc_msg)
        if not context.device:
            exc_msg = 'Device must be set in the context to issue a certificate.'
            raise ValueError(exc_msg)
        if not context.domain:
            exc_msg = 'Domain must be set in the context to issue a certificate.'
            raise ValueError(exc_msg)
        self._validate_domain_active(context)
        if not context.cert_requested:
            exc_msg = 'Certificate request must be set in the context to issue a certificate.'
            raise ValueError(exc_msg)

        cert_req = context.cert_requested
        ca = context.domain.get_issuing_ca_or_value_error()

        active_rollover = CaRolloverService.get_active_rollover(ca)
        if (
            active_rollover
            and active_rollover.state == CaRolloverState.TRANSITION
            and active_rollover.new_issuing_ca
            and active_rollover.new_issuing_ca.credential
        ):
            ca = active_rollover.new_issuing_ca
            self.logger.info('Using new CA for certificate signing (rollover in TRANSITION state)')

        public_key = cert_req._public_key if isinstance(cert_req, x509.CertificateBuilder) else cert_req.public_key()  # noqa: SLF001

        if not is_supported_public_key(public_key):
            err_msg = f'The public key in the certificate is missing or of unsupported type: {type(public_key)}.'
            raise TypeError(err_msg)

        if not ca.is_active:
            err_msg = f'Issuing CA "{ca}" is not active.'
            raise ValueError(err_msg)
        issuing_credential = ca.get_credential()
        if not issuing_credential:
            err_msg = 'Issuing CA does not have a credential'
            raise ValueError(err_msg)
        if (
            issuing_credential.certificate is None
            or issuing_credential.certificate.certificate_status != CertificateModel.CertificateStatus.OK
        ):
            err_msg = 'Issuing CA certificate is expired, not yet valid, or revoked.'
            raise ValueError(err_msg)
        issuer_certificate = issuing_credential.get_certificate()
        now = dt.datetime.now(dt.UTC)
        if not issuer_certificate.not_valid_before_utc <= now < issuer_certificate.not_valid_after_utc:
            err_msg = 'Issuing CA certificate is not currently valid.'
            raise ValueError(err_msg)
        try:
            ca_constraints = issuer_certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
            ca_key_usage = issuer_certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound as exc:
            err_msg = 'Issuing CA certificate is missing required CA extensions.'
            raise ValueError(err_msg) from exc
        if not ca_constraints.ca or not ca_key_usage.key_cert_sign:
            err_msg = 'Issuing CA certificate does not permit certificate signing.'
            raise ValueError(err_msg)
        context.issuer_credential = issuing_credential

        signature_suite = SignatureSuite.from_certificate(issuer_certificate)
        if not signature_suite.public_key_matches_signature_suite(public_key):
            ca_key_type = signature_suite.public_key_info.public_key_algorithm_oid.verbose_name
            err_msg = (
                'Requested certificate public key type does not match the issuing CA key type. '
                f'The issuing CA uses {ca_key_type}; choose a matching certificate key type.'
            )
            raise ValueError(err_msg)

        hash_algorithm_enum = signature_suite.algorithm_identifier.hash_algorithm

        if hash_algorithm_enum is None:
            hash_algorithm = None
        else:
            hash_algorithm = hash_algorithm_enum.hash_algorithm()

            if not isinstance(hash_algorithm, get_args(AllowedCertSignHashAlgos)):
                err_msg = (
                    f'The hash algorithm must be one of {AllowedCertSignHashAlgos}, but found {type(hash_algorithm)}'
                )
                raise TypeError(err_msg)

        hash_algorithm = resolve_issuer_signing_hash(ca, issuer_certificate, hash_algorithm)

        certificate_builder = context.cert_requested_profile_validated
        if certificate_builder is None:
            exc_msg = 'The certificate request has not been validated against a profile.'
            raise ValueError(exc_msg)

        certificate_builder = certificate_builder.issuer_name(issuing_credential.get_certificate().subject)

        certificate_builder = certificate_builder.serial_number(x509.random_serial_number())
        certificate_builder = certificate_builder.public_key(public_key)

        issuer_public_key = _as_authority_key_identifier_public_key(issuing_credential.get_certificate().public_key())

        default_extensions = {
            x509.BasicConstraints: (x509.BasicConstraints(ca=False, path_length=None), False),
            x509.KeyUsage: (
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=True,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                True,
            ),
            x509.AuthorityKeyIdentifier: (
                x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_public_key),  # type: ignore[arg-type]
                False,
            ),
            x509.SubjectKeyIdentifier: (x509.SubjectKeyIdentifier.from_public_key(public_key), False),
            x509.CRLDistributionPoints: (
                x509.CRLDistributionPoints(
                    [
                        x509.DistributionPoint(
                            full_name=[
                                x509.UniformResourceIdentifier(self._get_crl_distribution_point_url(context, ca.id))
                            ],
                            relative_name=None,
                            reasons=None,
                            crl_issuer=None,
                        ),
                    ]
                ),
                False,
            ),
        }

        for ext, critical in default_extensions.values():
            with contextlib.suppress(ValueError):  # extension already present
                certificate_builder = certificate_builder.add_extension(ext, critical)

        issuer_private_key = issuing_credential.get_private_key()
        actual_issuer_key = _unwrap_mldsa_managed_key(issuer_private_key)
        actual_issuer_key = validate_certificate_signing_private_key(actual_issuer_key)

        signed_cert = certificate_builder.sign(
            private_key=actual_issuer_key,
            algorithm=hash_algorithm,
        )
        self._save_credential(context, signed_cert, issuing_credential)


class RemoteCaCertificateIssueProcessor(CertificateIssueProcessor, LoggerMixin):
    """Operation processor for issuing certificates via a remote CA."""

    def __init__(self, ca_type: str = 'est') -> None:
        """Initialize the remote CA certificate issue processor.

        Args:
            ca_type: The type of remote CA ('est' or 'cmp'). Defaults to 'est'.
        """
        self.ca_type = ca_type

    def process_operation(self, context: BaseRequestContext) -> None:
        """Process the certificate issuance operation via a remote CA.

        This processor forwards the certificate signing request to a remote
        issuing CA using the appropriate protocol (EST or CMP).

        Args:
            context: The certificate request context.

        Raises:
            TypeError: If context is not a BaseCertificateRequestContext.
            ValueError: If required context fields are missing or invalid.
        """
        if not isinstance(context, BaseCertificateRequestContext):
            exc_msg = 'Certificate issuance requires a subclass of BaseCertificateRequestContext.'
            raise TypeError(exc_msg)

        if not context.device:
            exc_msg = 'Device must be set in the context to issue a certificate.'
            raise ValueError(exc_msg)

        if not context.domain:
            exc_msg = 'Domain must be set in the context to issue a certificate.'
            raise ValueError(exc_msg)

        self._validate_domain_active(context)

        if not context.domain.issuing_ca:
            exc_msg = 'Domain must have an associated issuing CA.'
            raise ValueError(exc_msg)
        if not context.domain.issuing_ca.is_active:
            exc_msg = f'Issuing CA "{context.domain.issuing_ca}" is not active.'
            raise ValueError(exc_msg)

        if not context.cert_requested:
            exc_msg = 'Certificate request must be set in the context to issue a certificate.'
            raise ValueError(exc_msg)

        if self.ca_type == 'est':
            self._process_est_enrollment(context)
        elif self.ca_type == 'cmp':
            self._process_cmp_enrollment(context)
        else:
            exc_msg = f'Unknown remote CA type: {self.ca_type}'
            raise ValueError(exc_msg)

    def _save_validated_remote_credential(
        self,
        context: BaseCertificateRequestContext,
        issuer_path: list[x509.Certificate],
    ) -> None:
        """Validate remote output before saving it, without holding locks over HTTP."""
        certificate = context.issued_certificate
        if certificate is None or context.device is None or context.domain is None:
            msg = 'Remote issuance requires a certificate, device and domain.'
            raise ValueError(msg)
        validate_upstream_issuance_result(context)
        common_names = certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        cn = common_names[0].value if common_names else '(no CN set)'
        common_name = cn.decode() if isinstance(cn, bytes) else cn
        issued_credential_type, profile = self._get_credential_type_for_template(context)
        remote_type = (
            RemoteIssuedCredentialModel.RemoteIssuedCredentialType.DOMAIN_CREDENTIAL
            if issued_credential_type == IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL
            else RemoteIssuedCredentialModel.RemoteIssuedCredentialType.RA_DEVICE
        )
        with transaction.atomic():
            CredentialSaver(device=context.device, domain=context.domain).save_remote_keyless_credential(
                certificate,
                issuer_path,
                common_name,
                profile,
                issued_credential_type=remote_type,
                replace_existing=context.client_certificate is not None,
                replace_certificate=context.client_certificate,
            )
            if isinstance(context, CmpCertificateRequestContext):
                context.issuer_credential = self._get_keyless_issuer_credential(issuer_path)
            retire_bootstrap_credential_after_domain_identity(context)
            domain_name = context.domain.unique_name if context.domain else 'unknown'
            device_name = context.device.common_name if context.device else 'unknown'
            protocol = getattr(context, 'protocol', None) or self.ca_type
            AuditLog.create_entry(
                operation_type=AuditLog.OperationType.CREDENTIAL_ISSUED,
                target=context.device,
                target_display=f'Device: {device_name} | Domain: {domain_name} | Protocol: {protocol}',
                actor=context.actor,
            )

    def _validate_est_enrollment_config(self, issuing_ca: CaModel) -> None:
        """Validate EST enrollment configuration.

        Args:
            issuing_ca: The issuing CA model.

        Raises:
            ValueError: If any required configuration is missing or invalid.
        """
        if issuing_ca.ca_type not in (CaModel.CaTypeChoice.REMOTE_ISSUING_EST, CaModel.CaTypeChoice.REMOTE_EST_RA):
            exc_msg = f'Expected REMOTE_ISSUING_EST or REMOTE_EST_RA, got {issuing_ca.get_ca_type_display()}'
            raise ValueError(exc_msg)

        if not issuing_ca.remote_host:
            exc_msg = 'Remote EST host is not configured for the issuing CA.'
            raise ValueError(exc_msg)

        if not issuing_ca.remote_port:
            exc_msg = 'Remote EST port is not configured for the issuing CA.'
            raise ValueError(exc_msg)

        if not issuing_ca.remote_path:
            exc_msg = 'Remote EST path is not configured for the issuing CA.'
            raise ValueError(exc_msg)

        if not issuing_ca.chain_truststore:
            exc_msg = 'Chain truststore is not configured for the issuing CA.'
            raise ValueError(exc_msg)

    def _build_est_context(
        self, context: BaseCertificateRequestContext, issuing_ca: CaModel
    ) -> EstCertificateRequestContext:
        """Build EST certificate request context.

        Args:
            context: The base certificate request context.
            issuing_ca: The issuing CA model.

        Returns:
            The EST certificate request context.
        """
        est_password = None
        if issuing_ca.no_onboarding_config:
            est_password = issuing_ca.no_onboarding_config.est_password

        tls_truststore = (
            issuing_ca.no_onboarding_config.trust_store
            if issuing_ca.no_onboarding_config and issuing_ca.no_onboarding_config.trust_store
            else issuing_ca.chain_truststore
        )

        return EstCertificateRequestContext(
            operation='simpleenroll',
            protocol='est',
            domain=context.domain,
            device=context.device,
            certificate_profile_model=context.certificate_profile_model,
            cert_profile_str=context.cert_profile_str,
            cert_requested=context.cert_requested,
            est_server_host=issuing_ca.remote_host,
            est_server_port=issuing_ca.remote_port,
            est_server_path=issuing_ca.remote_path,
            est_username=issuing_ca.est_username,
            est_password=est_password,
            est_server_truststore=tls_truststore,
        )

    def _process_est_enrollment(self, context: BaseCertificateRequestContext) -> None:
        """Process certificate issuance via remote EST CA.

        Args:
            context: The certificate request context.

        Raises:
            ValueError: If EST server configuration is invalid or enrollment fails.
            EstClientError: If communication with the EST server fails.
        """
        if context.domain is None or context.device is None:
            exc_msg = 'Domain must be set in the certificate request context.'
            raise ValueError(exc_msg)

        issuing_ca = context.domain.issuing_ca
        if not issuing_ca:
            exc_msg = 'Issuing CA must be set in the domain.'
            raise ValueError(exc_msg)
        if not issuing_ca.is_active:
            exc_msg = f'Issuing CA "{issuing_ca}" is not active.'
            raise ValueError(exc_msg)

        self._validate_est_enrollment_config(issuing_ca)

        est_context = self._build_est_context(context, issuing_ca)

        csr = context.cert_requested
        if isinstance(csr, x509.CertificateBuilder):
            exc_msg = 'Cannot extract CSR from CertificateBuilder for EST enrollment.'
            raise TypeError(exc_msg)
        if csr is None:
            exc_msg = 'Certificate request is required for EST enrollment.'
            raise ValueError(exc_msg)

        est_client = EstClient(est_context)
        try:
            issued_cert, extra_certs = est_client.simple_enroll(csr)
        except Exception as e:
            exc_msg = f'EST enrollment failed: {e!s}'
            raise ValueError(exc_msg) from e

        if issuing_ca.chain_truststore is None:
            exc_msg = 'Chain truststore is required for EST enrollment.'
            raise ValueError(exc_msg)

        ca_chain = [
            cert.certificate.get_certificate_serializer().as_crypto()
            for cert in issuing_ca.chain_truststore.truststoreordermodel_set.order_by('order')
        ]

        issuer_path = validate_issued_certificate_path(issued_cert, ca_chain, extra_certs)[1:]
        context.issued_certificate = issued_cert
        context.issued_certificate_chain = issuer_path
        self._save_validated_remote_credential(context, issuer_path)
        self.logger.info('Successfully issued certificate via remote EST CA: %s', issuing_ca.unique_name)

    @staticmethod
    def _get_cmp_truststore(issuing_ca: CaModel) -> 'TruststoreModel | None':
        """Return the truststore holding the upstream CMP CA chain."""
        config = issuing_ca.no_onboarding_config
        return (config.trust_store if config and config.trust_store else None) or issuing_ca.chain_truststore

    def _validate_cmp_enrollment_config(self, issuing_ca: CaModel) -> None:
        """Validate the CMP RA configuration.

        Raises:
            ValueError: If any required configuration is missing or invalid.
        """
        if issuing_ca.ca_type != CaModel.CaTypeChoice.REMOTE_CMP_RA:
            exc_msg = f'Expected REMOTE_CMP_RA, got {issuing_ca.get_ca_type_display()}'
            raise ValueError(exc_msg)
        if not issuing_ca.remote_host:
            exc_msg = 'Remote CMP host is not configured for the issuing CA.'
            raise ValueError(exc_msg)
        if not issuing_ca.remote_port:
            exc_msg = 'Remote CMP port is not configured for the issuing CA.'
            raise ValueError(exc_msg)
        if not issuing_ca.remote_path:
            exc_msg = 'Remote CMP path is not configured for the issuing CA.'
            raise ValueError(exc_msg)
        if not (issuing_ca.no_onboarding_config and issuing_ca.no_onboarding_config.cmp_shared_secret):
            exc_msg = 'CMP shared secret is not configured for the issuing CA.'
            raise ValueError(exc_msg)
        if self._get_cmp_truststore(issuing_ca) is None:
            exc_msg = 'CA truststore is not configured for the issuing CA.'
            raise ValueError(exc_msg)

    @staticmethod
    def _load_truststore_chain(truststore: 'TruststoreModel') -> list[x509.Certificate]:
        """Load the ordered certificates of a truststore."""
        return [
            entry.certificate.get_certificate_serializer().as_crypto()
            for entry in truststore.truststoreordermodel_set.order_by('order')
        ]

    @staticmethod
    def _validate_cmp_issued_certificate(
        issued_cert: x509.Certificate,
        extra_certs: list[x509.Certificate],
        ca_chain: list[x509.Certificate],
        device_public_key: object,
    ) -> list[x509.Certificate]:
        """Validate the certificate returned by the upstream CMP CA.

        Returns:
            The verified issuer path, from the direct issuer up to the trusted certificate.

        Raises:
            ValueError: If the key does not match, the certificate is a CA, or it does not chain to the truststore.
        """
        spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        if issued_cert.public_key().public_bytes(*spki) != device_public_key.public_bytes(*spki):  # type: ignore[attr-defined]
            exc_msg = 'Issued certificate public key does not match the device public key.'
            raise ValueError(exc_msg)

        try:
            basic_constraints = issued_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            basic_constraints = None
        if basic_constraints is not None and basic_constraints.ca:
            exc_msg = 'Issued certificate is a CA certificate, which is not allowed.'
            raise ValueError(exc_msg)

        return validate_issued_certificate_path(issued_cert, ca_chain, extra_certs)[1:]

    @staticmethod
    def _get_keyless_issuer_credential(issuer_path: list[x509.Certificate]) -> CredentialModel:
        """Return (creating once) a keyless credential for the upstream issuing CA."""
        issuer, chain = issuer_path[0], issuer_path[1:]
        existing = CredentialModel.objects.filter(
            certificate__sha256_fingerprint=issuer.fingerprint(hashes.SHA256()).hex().upper(),
            private_key='',
            credential_type=CredentialModel.CredentialTypeChoice.ISSUING_CA,
        ).first()
        if existing is not None:
            return existing
        return CredentialModel.save_keyless_credential(
            issuer,
            chain,
            CredentialModel.CredentialTypeChoice.ISSUING_CA,
        )

    @staticmethod
    def _upstream_cmp_path(remote_path: str, cert_profile: str | None) -> str:
        """Insert the certificate profile into Trustpoint-style paths (``.../p/<domain>/certification``)."""
        if not cert_profile:
            return remote_path
        return re.sub(
            r'^(/\.well-known/cmp/p/[^/~]+)/(certification/?)$',
            rf'\1/{cert_profile}/\2',
            remote_path,
        )

    def _build_cmp_request_message(
        self,
        context: BaseCertificateRequestContext,
        issuing_ca: CaModel,
        ca_chain: list[x509.Certificate],
    ) -> tuple[CmpCertificateRequestContext, object]:
        """Build a new upstream CMP CR (raVerified) from the validated profile request.

        Returns:
            The upstream CMP context and the device public key.
        """
        builder = context.cert_requested_profile_validated
        if not isinstance(builder, x509.CertificateBuilder):
            exc_msg = 'Validated certificate request is required for CMP RA enrollment.'
            raise TypeError(exc_msg)

        subject = builder._subject_name  # noqa: SLF001
        # The profile-validated builder carries no key; the device key lives in the original request.
        cert_req = context.cert_requested
        public_key = (
            cert_req._public_key  # noqa: SLF001
            if isinstance(cert_req, x509.CertificateBuilder)
            else (cert_req.public_key() if cert_req is not None else None)
        )
        if subject is None or public_key is None:
            exc_msg = 'Certificate request must contain a subject and a public key.'
            raise ValueError(exc_msg)
        extensions = [
            ext
            for ext in builder._extensions  # noqa: SLF001
            if not isinstance(ext.value, x509.CRLDistributionPoints)
        ]

        no_onboarding_config = issuing_ca.no_onboarding_config
        if no_onboarding_config is None or not ca_chain:
            exc_msg = 'CMP RA configuration is incomplete.'
            raise ValueError(exc_msg)

        cmp_context = CmpCertificateRequestContext(
            protocol='cmp',
            operation='certification',
            cmp_server_host=issuing_ca.remote_host,
            cmp_server_port=issuing_ca.remote_port,
            cmp_server_path=self._upstream_cmp_path(issuing_ca.remote_path, context.cert_profile_str),
            cmp_shared_secret=no_onboarding_config.cmp_shared_secret,
            cmp_server_truststore=self._get_cmp_truststore(issuing_ca),
            request_data={
                'subject': subject,
                'public_key': public_key,
                'extensions': extensions or None,
                'recipient_name': ca_chain[0].subject.rfc4514_string(),
                'use_initialization_request': False,
                'proof_of_possession': 'ra_verified',
                'prepare_shared_secret_protection': True,
                'sender_kid': issuing_ca.cmp_sender_kid,
            },
        )
        try:
            CmpMessageBuilder().build(cmp_context)
        except (CmpMessageBuilderError, ValueError, TypeError) as e:
            exc_msg = f'Failed to build upstream CMP request: {e!s}'
            raise ValueError(exc_msg) from e
        return cmp_context, public_key

    def _process_cmp_enrollment(self, context: BaseCertificateRequestContext) -> None:
        """Process certificate issuance via a remote CMP CA with Trustpoint acting as RA.

        A new upstream CR (raVerified PoP, PBM protected) is built from the validated request;
        only synchronous issuance is supported.

        Raises:
            ValueError: If the configuration is invalid, the upstream request fails or validation fails.
        """
        if context.domain is None or context.device is None:
            exc_msg = 'Domain and device must be set in the certificate request context.'
            raise ValueError(exc_msg)
        issuing_ca = context.domain.issuing_ca
        if not issuing_ca:
            exc_msg = 'Issuing CA must be set in the domain.'
            raise ValueError(exc_msg)
        if not issuing_ca.is_active:
            exc_msg = f'Issuing CA "{issuing_ca}" is not active.'
            raise ValueError(exc_msg)

        self._validate_cmp_enrollment_config(issuing_ca)
        truststore = self._get_cmp_truststore(issuing_ca)
        if truststore is None:
            exc_msg = 'CA truststore is not configured for the issuing CA.'
            raise ValueError(exc_msg)
        ca_chain = self._load_truststore_chain(truststore)

        cmp_context, device_public_key = self._build_cmp_request_message(context, issuing_ca, ca_chain)
        if cmp_context.parsed_message is None:
            exc_msg = 'Upstream CMP request message was not built.'
            raise ValueError(exc_msg)

        try:
            issued_cert, extra_certs = CmpClient(cmp_context).send_and_extract_certificate(
                cmp_context.parsed_message,
                add_shared_secret_protection=True,
            )
        except CmpClientError as e:
            exc_msg = f'Upstream CMP enrollment failed (only synchronous issuance is supported): {e!s}'
            raise ValueError(exc_msg) from e

        issuer_path = self._validate_cmp_issued_certificate(issued_cert, extra_certs, ca_chain, device_public_key)

        context.issued_certificate = issued_cert
        context.issued_certificate_chain = issuer_path
        self._save_validated_remote_credential(context, issuer_path)
        self.logger.info('Successfully issued certificate via remote CMP RA CA: %s', issuing_ca.unique_name)
