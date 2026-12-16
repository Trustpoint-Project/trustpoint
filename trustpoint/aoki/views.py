# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""This module contains the AOKI endpoints (views)."""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from django.http import JsonResponse
from django.views import View
from trustpoint_core.oid import AlgorithmIdentifier

from pki.models.certificate import CertificateModel
from pki.models.credential import CredentialModel, IDevIDReferenceModel
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from pki.util.idevid import IDevIDAuthenticationError, IDevIDAuthenticator
from pki.util.x509 import ClientCertificateAuthenticationError, NginxTLSClientCertExtractor
from request.request_validator.http_req import TrustedProxyHeadersValidation
from trustpoint.logger import LoggerMixin
from trustpoint.views.base import LoggedHttpResponse

if TYPE_CHECKING:
    from django.http import HttpRequest

    from pki.models.domain import DomainModel


class AokiServiceMixin:
    """Mixin for AOKI functionality."""

    @staticmethod
    def get_idevid_owner_san_uri(idevid_cert: x509.Certificate) -> str:
        """Get the Owner ID SAN URI corresponding to a IDevID certificate.

        Formatted as 'dev-owner:cert:<IDevID-Subject-serialNumber>_<IDevID-SHA256-Fingerprint>'
        """
        try:
            sn_b = idevid_cert.subject.get_attributes_for_oid(x509.NameOID.SERIAL_NUMBER)[0].value
            idevid_subj_sn = sn_b.decode() if isinstance(sn_b, bytes) else sn_b
        except (ValueError, IndexError):
            idevid_subj_sn = ''
        idevid_sha256_fingerprint = idevid_cert.fingerprint(hashes.SHA256()).hex()
        return f'dev-owner:cert:{idevid_subj_sn}_{idevid_sha256_fingerprint}'

    @staticmethod
    def get_idevid_owner_san_uris_from_san(idevid_cert: x509.Certificate) -> list[str] | None:
        """Get the Owner ID SAN URI(s) from the IDevID certificate SAN, or None if there is no URI in the IDevID SAN."""
        try:
            san_ext = idevid_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        except x509.ExtensionNotFound:
            return None
        san_uris = san_ext.value.get_values_for_type(x509.UniformResourceIdentifier)
        owner_san_uris = [('dev-owner:uri:' + uri) for uri in san_uris]
        return owner_san_uris or None

    @staticmethod
    def get_owner_credential(idevid_cert: x509.Certificate) -> CredentialModel | None:
        """Get the Device Owner ID credential corresponding to a IDevID cert, or None if it does not exist in the DB.

        This does not perform any authentication or validation of the IDevID certificate! Use IDevIDAuthenticator first.
        """
        idevid_san_uri = AokiServiceMixin.get_idevid_owner_san_uri(idevid_cert)
        # Method A: Look for direct DevOwnerID reference to the IDevID certificate
        owner_cred_ref = IDevIDReferenceModel.objects.filter(idevid_ref=idevid_san_uri).first()
        if owner_cred_ref is not None:
            credential = AokiServiceMixin._get_matching_owner_credential(owner_cred_ref)
            if credential is not None:
                return credential
        uri_refs = AokiServiceMixin.get_idevid_owner_san_uris_from_san(idevid_cert) or []
        for uri_ref in dict.fromkeys(uri_refs):
            owner_cred_ref = IDevIDReferenceModel.objects.filter(idevid_ref=uri_ref).first()
            if owner_cred_ref is not None:
                credential = AokiServiceMixin._get_matching_owner_credential(owner_cred_ref)
                if credential is not None:
                    return credential
        return None

    @staticmethod
    def _get_matching_owner_credential(reference: IDevIDReferenceModel) -> CredentialModel | None:
        """Use the newest usable certificate that actually contains the matched reference."""
        references = (
            IDevIDReferenceModel.objects.filter(idevid_ref=reference.idevid_ref)
            .select_related('dev_owner_id__credential__certificate')
            .order_by('-dev_owner_id__created_at')
        )
        for ref in references:
            credential = ref.dev_owner_id.credential
            if credential.certificate is None:
                continue
            if not credential.private_key and not credential.managed_private_key_id:
                continue
            certificate = credential.certificate
            if certificate.certificate_status != CertificateModel.CertificateStatus.OK:
                continue
            try:
                san = (
                    certificate.get_certificate_serializer()
                    .as_crypto()
                    .extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    .value
                )
            except x509.ExtensionNotFound:
                continue
            if reference.idevid_ref in san.get_values_for_type(x509.UniformResourceIdentifier):
                return credential
        return None

    @staticmethod
    def get_domain_based_owner_credential(domain: DomainModel | None) -> CredentialModel | None:
        """Get the domain-based (CA pinning) DevOwnerID credential for a given domain, or None if it does not exist."""
        if not domain:
            return None
        try:
            domain_ca_cert = domain.get_issuing_ca_or_value_error().get_certificate()
        except ValueError:
            return None
        if not domain_ca_cert:
            return None
        ca_sha256_fingerprint = domain_ca_cert.fingerprint(hashes.SHA256()).hex()
        owner_cred_ref = IDevIDReferenceModel.objects.filter(idevid_ref=f'dev-owner:ca:{ca_sha256_fingerprint}').first()
        if not owner_cred_ref:
            return None
        return AokiServiceMixin._get_matching_owner_credential(owner_cred_ref)


class AokiInitializationRequestView(AokiServiceMixin, LoggerMixin, View):
    """View for handling AOKI initialization requests."""

    http_method_names = ('get',)

    def get(  # noqa: PLR0911 - each failure has its own protocol status
        self, request: HttpRequest, *args: Any, **kwargs: Any
    ) -> LoggedHttpResponse | JsonResponse:
        """Handle GET requests for AOKI initialization."""
        del args, kwargs  # Unused
        tls_cert = ActiveTrustpointTlsServerCredentialModel.objects.first()
        if not tls_cert or not tls_cert.credential:
            return LoggedHttpResponse(
                'No TLS server certificate available. Are you on the development server?', status=500
            )
        try:
            TrustedProxyHeadersValidation().validate_request_peer(request)
            client_cert, intermediary_cas = NginxTLSClientCertExtractor.get_client_cert_as_x509(request)
        except (ClientCertificateAuthenticationError, ValueError):
            self.logger.warning('AOKI initialization rejected: client certificate was not supplied by a trusted proxy.')
            return LoggedHttpResponse('No valid TLS client certificate provided.', status=401)

        try:
            domain, _idevid_subj_sn = IDevIDAuthenticator.authenticate_idevid_from_x509_no_device(
                client_cert, intermediary_cas, domain=None
            )
        except IDevIDAuthenticationError:
            self.logger.exception('IDevID authentication failed.')
            return LoggedHttpResponse('IDevID authentication failed.', status=403)
        except (ValueError, TypeError):
            self.logger.exception('IDevID truststore configuration is unusable.')
            return LoggedHttpResponse('IDevID validation is unavailable.', status=503)

        owner_cred = self.get_owner_credential(client_cert)
        if not owner_cred:
            return LoggedHttpResponse('No DevOwnerID present for this IDevID.', status=422)
        try:
            owner_pk = owner_cred.get_private_key()
        except (RuntimeError, ValueError):
            self.logger.exception('Owner private key is unavailable for AOKI initialization.')
            return LoggedHttpResponse('The DevOwnerID private key is unavailable.', status=503)

        try:
            owner_id_cert = owner_cred.certificate_or_error
            owner_cert_pem = owner_id_cert.get_certificate_serializer().as_pem().decode()
            tls_cert_pem = tls_cert.credential.certificate_or_error.get_certificate_serializer().as_pem().decode()
        except ValueError:
            self.logger.warning('Owner or TLS credential has no certificate')
            return LoggedHttpResponse('Owner or TLS credential has no certificate.', status=500)

        aoki_init_response = {
            'aoki-init': {
                'version': '1.0',
                'enrollment-info': {
                    'protocols': [
                        {'protocol': 'EST', 'url': f'/.well-known/est/{domain.unique_name}/domain_credential/'}
                    ]
                },
                'owner-id-cert': owner_cert_pem,
                'tls-truststore': tls_cert_pem,
            },
        }
        resp = JsonResponse(aoki_init_response)

        if isinstance(owner_pk, rsa.RSAPrivateKey):
            owner_signature = owner_pk.sign(
                data=resp.content,
                padding=padding.PKCS1v15(),
                algorithm=hashes.SHA256(),
            )
            signature_algo = AlgorithmIdentifier.RSA_SHA256.dotted_string
        elif isinstance(owner_pk, ec.EllipticCurvePrivateKey):
            owner_signature = owner_pk.sign(
                data=resp.content,
                signature_algorithm=ec.ECDSA(hashes.SHA256()),
            )
            signature_algo = AlgorithmIdentifier.ECDSA_SHA256.dotted_string
        else:
            self.logger.warning('Unsupported AOKI owner key type: %s', type(owner_pk).__name__)
            return JsonResponse(
                {'detail': 'This DevOwnerID key type is not supported for AOKI signing.'},
                status=501,
            )

        resp.headers['AOKI-Signature'] = base64.b64encode(owner_signature).decode()
        resp.headers['AOKI-Signature-Algorithm'] = signature_algo
        self.logger.info(
            'AOKI initialization response signed for domain %s',
            domain.unique_name,
        )

        return resp
