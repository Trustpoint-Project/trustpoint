# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""CMP-specific message responder classes."""

from __future__ import annotations

import datetime as dt
import secrets
from typing import TYPE_CHECKING, cast

from cryptography import x509
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.serialization import Encoding
from pyasn1.codec.der import decoder, encoder  # type: ignore[import-untyped]
from pyasn1.type import tag, univ, useful  # type: ignore[import-untyped]
from pyasn1_modules import rfc2459, rfc4210  # type: ignore[import-untyped]
from trustpoint_core.oid import HashAlgorithm, SignatureSuite

from cmp.der import der_tlv as _der_tlv
from cmp.models import CmpTransactionModel
from cmp.util import cmp_hmac_algorithm
from devices.secrets import retire_onboarding_secrets
from pki.models.ca_rollover import CaRolloverState
from pki.services.ca_rollover import CaRolloverService
from request.message_responder.base import AbstractMessageResponder
from request.message_responder.ca_pubs import build_ca_pubs, load_ca_pubs_certificates
from request.operation_processor import LocalCaCmpSignatureProcessor
from request.operation_processor.cmp_general import CA_CERTS_OID
from request.request_context import (
    BaseRequestContext,
    CmpBaseRequestContext,
    CmpCertConfRequestContext,
    CmpCertificateRequestContext,
    CmpGeneralRequestContext,
    CmpPollRequestContext,
    CmpRevocationRequestContext,
    HttpBaseRequestContext,
)
from trustpoint.logger import LoggerMixin

if TYPE_CHECKING:
    from pki.models import CredentialModel

CMP_MESSAGE_VERSION = 2
SENDER_NONCE_LENGTH = 16
HTTP_ERROR_STATUS_THRESHOLD = 400


class CmpMessageResponder(AbstractMessageResponder, LoggerMixin):
    """Builds response to CMP requests."""

    @staticmethod
    def build_response(context: BaseRequestContext) -> None:
        """Respond to a CMP message."""
        responder: CmpMessageResponder | None = None
        if context.error_details is not None or (
            context.http_response_status and context.http_response_status >= HTTP_ERROR_STATUS_THRESHOLD
        ):
            responder = CmpErrorMessageResponder()
        elif CmpTransactionResponder.respond_if_needed(context):
            return None
        elif isinstance(context, CmpCertConfRequestContext):
            responder = CmpPkiConfResponder()
        elif isinstance(context, CmpGeneralRequestContext):
            responder = CmpGeneralResponder()
        elif isinstance(context, CmpCertificateRequestContext) and context.issued_certificate:
            if context.operation == 'initialization':
                responder = CmpInitializationResponder()
            elif context.operation in ('certification', 'keyupdate'):
                responder = CmpCertificationResponder()
        elif isinstance(context, CmpRevocationRequestContext) and context.operation == 'revocation':
            responder = CmpRevocationResponder()

        if responder is None:
            exc_msg = 'No suitable responder found for this CMP message.'
            CmpMessageResponder.logger.warning(exc_msg)
            context.http_response_status = 500
            context.http_response_content = exc_msg
            responder = CmpErrorMessageResponder()

        return responder.build_response(context)

    @staticmethod
    def _get_encoded_protected_part(cmp_message: rfc4210.PKIMessage) -> bytes:
        """Encode the protected part of the CMP message."""
        protected_part = rfc4210.ProtectedPart()
        protected_part['header'] = cmp_message['header']
        protected_part['infoValue'] = cmp_message['body']
        return cast('bytes', encoder.encode(protected_part))

    @staticmethod
    def _build_response_message_header(
        serialized_pyasn1_message: rfc4210.PKIMessage,
        sender_kid: rfc2459.KeyIdentifier,
        issuer_cert: x509.Certificate | None,
    ) -> rfc4210.PKIHeader:
        """Builds the PKI response message header for CMP response messages."""
        header = rfc4210.PKIHeader()

        header['pvno'] = CMP_MESSAGE_VERSION

        if issuer_cert is not None:
            raw_issuing_ca_subject = issuer_cert.subject.public_bytes()
            # Build a directoryName GeneralName from the issuer subject DER.
            # directoryName is [4] IMPLICIT Name inside GeneralName.  Assigning
            # a plain rfc2459.Name() fails pyasn1's tag-compatibility check, so
            # we construct the tagged DER and let the BER decoder produce a
            # properly-tagged GeneralName value.
            tagged_dn_der = _der_tlv(0xA4, raw_issuing_ca_subject)
            sender, _ = decoder.decode(tagged_dn_der, asn1Spec=rfc2459.GeneralName())
        else:
            # Null / empty DN as directoryName
            empty_name_der = bytes([0x30, 0x00])  # empty SEQUENCE (empty RDNSequence)
            tagged_dn_der = _der_tlv(0xA4, empty_name_der)
            sender, _ = decoder.decode(tagged_dn_der, asn1Spec=rfc2459.GeneralName())
        header['sender'] = sender
        header['recipient'] = serialized_pyasn1_message['header']['sender']

        current_time = dt.datetime.now(dt.UTC).strftime('%Y%m%d%H%M%SZ')
        header['messageTime'] = useful.GeneralizedTime(current_time).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 0)
        )

        header['protectionAlg'] = serialized_pyasn1_message['header']['protectionAlg']

        header['senderKID'] = sender_kid

        header['transactionID'] = serialized_pyasn1_message['header']['transactionID']

        header['senderNonce'] = univ.OctetString(secrets.token_bytes(SENDER_NONCE_LENGTH)).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 5)
        )

        header['recipNonce'] = univ.OctetString(serialized_pyasn1_message['header']['senderNonce']).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 6)
        )

        header['generalInfo'] = serialized_pyasn1_message['header']['generalInfo']

        return header

    @staticmethod
    def _add_protection_shared_secret(
        pki_message: rfc4210.PKIMessage, context: CmpBaseRequestContext
    ) -> rfc4210.PKIMessage:
        """Adds HMAC-based shared-secret protection to the base PKI message."""
        if not context.cmp_shared_secret:
            err_msg = 'CMP shared secret is not set in the context.'
            raise ValueError(err_msg)
        shared_secret = context.cmp_shared_secret
        parsed_request_message: rfc4210.PKIMessage = context.parsed_message

        # We are just copying protection parameters from the request message
        # TODO(Air): Check if that is needed for compatibility and/or could lead to too weak parameters  # noqa: FIX002
        pbm_parameters_bitstring = parsed_request_message['header']['protectionAlg']['parameters']
        decoded_pbm, _ = decoder.decode(pbm_parameters_bitstring, asn1Spec=rfc4210.PBMParameter())

        # Generate fresh salt
        salt = secrets.token_bytes(len(decoded_pbm['salt']))

        response_pbm_parameters = decoded_pbm
        response_pbm_parameters['salt'] = decoded_pbm['salt'].clone(salt)

        pki_message['header']['protectionAlg']['parameters'] = encoder.encode(response_pbm_parameters)

        try:
            owf = HashAlgorithm.from_dotted_string(decoded_pbm['owf']['algorithm'].prettyPrint())
        except Exception as exception:
            err_msg = 'owf algorithm not supported.'
            raise ValueError(err_msg) from exception

        iteration_count = int(decoded_pbm['iterationCount'])

        shared_secret_bytes = shared_secret.encode()
        salted_secret = shared_secret_bytes + salt
        hmac_key = salted_secret
        for _ in range(iteration_count):
            hasher = hashes.Hash(owf.hash_algorithm())
            hasher.update(hmac_key)
            hmac_key = hasher.finalize()

        hmac_algorithm_oid = decoded_pbm['mac']['algorithm'].prettyPrint()
        try:
            hmac_algorithm = cmp_hmac_algorithm(hmac_algorithm_oid)
        except Exception as exception:
            err_msg = 'hmac algorithm not supported.'
            raise ValueError(err_msg) from exception

        encoded_protected_part = CmpMessageResponder._get_encoded_protected_part(pki_message)

        hmac_gen = hmac.HMAC(hmac_key, hmac_algorithm.hash_algorithm.hash_algorithm())

        hmac_gen.update(encoded_protected_part)
        hmac_digest = hmac_gen.finalize()

        pki_message['protection'] = rfc4210.PKIProtection(univ.BitString.fromOctetString(hmac_digest)).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 0)
        )

        return pki_message

    @staticmethod
    def _sign_pki_message(pki_message: rfc4210.PKIMessage, context: CmpBaseRequestContext) -> rfc4210.PKIMessage:
        """Applies signature-based protection to the base PKI message."""
        if context.operation == 'getcacerts':
            # Neither genp nor error responses may echo request-only generalInfo.
            pki_message['header']['generalInfo'].clear()
        credential = context.owner_credential or context.issuer_credential
        if credential is None and context.domain is not None:
            credential = context.domain.get_issuing_ca_or_value_error().credential
        if credential is None:
            msg = 'CMP response requires a signing credential.'
            raise ValueError(msg)
        algorithm = SignatureSuite.from_certificate(credential.get_certificate()).algorithm_identifier
        pki_message['header']['protectionAlg']['algorithm'] = algorithm.dotted_string
        pki_message['header']['protectionAlg']['parameters'] = univ.noValue
        encoded_protected_part = CmpMessageResponder._get_encoded_protected_part(pki_message)

        signing_processor = LocalCaCmpSignatureProcessor(encoded_protected_part)
        signing_processor.process_operation(context)
        signature = signing_processor.get_signature()

        pki_message['protection'] = rfc4210.PKIProtection(univ.BitString.fromOctetString(signature)).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 0)
        )

        return pki_message

    @staticmethod
    def _grant_implicit_confirm(pki_message: rfc4210.PKIMessage) -> rfc4210.PKIMessage:
        """Add the implicitConfirmGranted InfoTypeAndValue to the response generalInfo.

        Per RFC 9483 §3.1, the CA MUST include this OID in the ip/cp/kup
        generalInfo when it honours the client's implicitConfirm request,
        signalling that no certConf message is expected.

        OID 1.3.6.1.5.5.7.4.13 — id-it-implicitConfirm (RFC 4210)
        """
        _IMPLICIT_CONFIRM_OID = '1.3.6.1.5.5.7.4.13'  # noqa: N806
        pki_message['header'].setComponentByPosition(11)
        gi_schema = pki_message['header'].componentType.getTypeByPosition(11)
        itav_val = gi_schema.componentType.clone()
        itav_val['infoType'] = univ.ObjectIdentifier([int(x) for x in _IMPLICIT_CONFIRM_OID.split('.')])
        pki_message['header']['generalInfo'].append(itav_val)
        return pki_message

    @staticmethod
    def build_certificate_chain_with_rollover(
        issuer_credential: CredentialModel,
        context: BaseRequestContext,
    ) -> list[x509.Certificate]:
        """Build certificate chain, including new CA if in PREPARATION state."""
        certificate_chain = [
            issuer_credential.get_certificate(),
            *issuer_credential.get_certificate_chain(),
        ]

        if context.domain and context.domain.issuing_ca:
            active_rollover = CaRolloverService.get_active_rollover(context.domain.issuing_ca)
            if (
                active_rollover
                and active_rollover.state == CaRolloverState.PREPARATION
                and active_rollover.new_issuing_ca
                and active_rollover.new_issuing_ca.credential
            ):
                new_ca_credential = active_rollover.new_issuing_ca.credential
                new_ca_chain = [
                    new_ca_credential.get_certificate(),
                    *new_ca_credential.get_certificate_chain(),
                ]
                certificate_chain.extend(new_ca_chain)

        return certificate_chain

    @classmethod
    def _protect_and_respond(
        cls,
        pki_message: rfc4210.PKIMessage,
        context: CmpCertificateRequestContext | CmpPollRequestContext,
    ) -> None:
        """Apply CMP protection and write the encoded certificate response."""
        if context.implicit_confirm:
            pki_message = cls._grant_implicit_confirm(pki_message)
        elif isinstance(context.cmp_transaction, CmpTransactionModel):
            deadline = context.cmp_transaction.confirmation_deadline
            if deadline is not None:
                header = pki_message['header']
                header['messageTime'] = header['messageTime'].clone(
                    dt.datetime.now(dt.UTC).strftime('%Y%m%d%H%M%SZ'),
                )
                entry = header['generalInfo'].componentType.clone()
                entry['infoType'] = '1.3.6.1.5.5.7.4.14'  # id-it-confirmWaitTime
                entry['infoValue'] = encoder.encode(useful.GeneralizedTime(deadline.strftime('%Y%m%d%H%M%SZ')))
                header['generalInfo'].append(entry)
        if context.cmp_shared_secret:
            pki_message = cls._add_protection_shared_secret(pki_message=pki_message, context=context)
        else:
            pki_message = cls._sign_pki_message(pki_message=pki_message, context=context)

        encoded_message = encoder.encode(pki_message)

        if context.implicit_confirm and context.device and context.device.onboarding_config:
            retire_onboarding_secrets(context.device.onboarding_config)
        context.http_response_status = 200
        context.http_response_content = encoded_message
        context.http_response_content_type = 'application/pkixcmp'


class CmpInitializationResponder(CmpMessageResponder):
    """Respond to a CMP initialization request (IR) with the issued certificate (IP)."""

    @staticmethod
    def _build_base_ip_message(  # noqa: PLR0913
        parsed_message: rfc4210.PKIMessage,
        issued_cert: x509.Certificate | None,
        issuer_credential: CredentialModel,
        sender_kid: rfc2459.KeyIdentifier,
        signer_credential: CredentialModel | None = None,
        status: int = 0,
        status_text: str | None = None,
        context: BaseRequestContext | None = None,
    ) -> rfc4210.PKIMessage:
        """Builds the IP response message (without the protection)."""
        ip_header = CmpInitializationResponder._build_response_message_header(
            serialized_pyasn1_message=parsed_message,
            sender_kid=sender_kid,
            issuer_cert=signer_credential.get_certificate()
            if signer_credential
            else issuer_credential.get_certificate(),
        )

        ip_extra_certs = univ.SequenceOf()

        if context:
            certificate_chain = CmpMessageResponder.build_certificate_chain_with_rollover(issuer_credential, context)
        else:
            certificate_chain = [
                issuer_credential.get_certificate(),
                *issuer_credential.get_certificate_chain(),
            ]

        if signer_credential and issuer_credential.pk != signer_credential.pk:
            # Include both the DevOwnerID (signer) and the Issuer CA in extraCerts
            signer_chain = [
                signer_credential.get_certificate(),
                *signer_credential.get_certificate_chain(),
            ]
            certificate_chain = signer_chain + certificate_chain
        for certificate in certificate_chain:
            der_bytes = certificate.public_bytes(encoding=Encoding.DER)
            asn1_certificate, _ = decoder.decode(der_bytes, asn1Spec=rfc4210.CMPCertificate())
            ip_extra_certs.append(asn1_certificate)

        ip_body = rfc4210.PKIBody()
        ip_body['ip'] = rfc4210.CertRepMessage().subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 1)
        )
        # AOKI devices trust only the DevOwner root and must not receive other CAs here.
        is_aoki = isinstance(context, BaseRequestContext) and context.owner_credential is not None
        ip_body['ip']['caPubs'] = build_ca_pubs([] if is_aoki else load_ca_pubs_certificates())

        cert_response = rfc4210.CertResponse()
        cert_response['certReqId'] = 0

        pki_status_info = rfc4210.PKIStatusInfo()
        pki_status_info['status'] = status
        if status_text:
            pki_status_info['statusString'].append(status_text)
        cert_response['status'] = pki_status_info

        if issued_cert is not None:
            cmp_cert = rfc4210.CMPCertificate().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0)
            )

            encoded_cert = issued_cert.public_bytes(encoding=Encoding.DER)
            der_cert, _ = decoder.decode(encoded_cert, asn1Spec=rfc4210.CMPCertificate())
            cmp_cert.setComponentByName('tbsCertificate', der_cert['tbsCertificate'])
            cmp_cert.setComponentByName('signatureValue', der_cert['signatureValue'])
            cmp_cert.setComponentByName('signatureAlgorithm', der_cert['signatureAlgorithm'])
            cert_or_enc_cert = rfc4210.CertOrEncCert()
            cert_or_enc_cert['certificate'] = cmp_cert

            cert_response['certifiedKeyPair']['certOrEncCert'] = cert_or_enc_cert

        ip_body['ip']['response'].append(cert_response)

        ip_message = rfc4210.PKIMessage()
        ip_message['header'] = ip_header
        ip_message['body'] = ip_body
        for extra_cert in ip_extra_certs:
            ip_message['extraCerts'].append(extra_cert)

        return ip_message

    @staticmethod
    def build_response(context: BaseRequestContext) -> None:
        """Respond to a CMP initialization message with the issued certificate."""
        if not isinstance(context, CmpCertificateRequestContext):
            exc_msg = 'CmpInitializationResponder requires a CmpCertificateRequestContext.'
            raise TypeError(exc_msg)

        if context.issued_certificate is None:
            exc_msg = 'Issued certificate is not set in the context.'
            raise ValueError(exc_msg)

        if context.issuer_credential is None:
            exc_msg = 'Issuer credential is not set in the context.'
            raise ValueError(exc_msg)
        issuing_ca_credential = context.issuer_credential

        # AOKI: Sign with owner credential
        signer_credential = context.owner_credential or issuing_ca_credential

        sender_ski = x509.SubjectKeyIdentifier.from_public_key(signer_credential.get_certificate().public_key())
        sender_kid = rfc2459.KeyIdentifier(sender_ski.digest).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 2)
        )

        pki_message = CmpInitializationResponder._build_base_ip_message(
            parsed_message=context.parsed_message,
            issued_cert=context.issued_certificate,
            sender_kid=sender_kid,
            issuer_credential=issuing_ca_credential,
            signer_credential=signer_credential,
            context=context,
        )
        CmpInitializationResponder._protect_and_respond(pki_message, context)


class CmpCertificationResponder(CmpMessageResponder):
    """Respond to a CMP certification request (CR) with the issued certificate (CP)."""

    @staticmethod
    def _build_base_cp_message(  # noqa: PLR0913
        parsed_message: rfc4210.PKIMessage,
        issued_cert: x509.Certificate | None,
        issuer_credential: CredentialModel,
        sender_kid: rfc2459.KeyIdentifier,
        status: int = 0,
        status_text: str | None = None,
        context: BaseRequestContext | None = None,
    ) -> rfc4210.PKIMessage:
        """Builds the CR response message (without the protection)."""
        cp_header = CmpCertificationResponder._build_response_message_header(
            serialized_pyasn1_message=parsed_message,
            sender_kid=sender_kid,
            issuer_cert=issuer_credential.get_certificate(),
        )

        cp_extra_certs = univ.SequenceOf()

        if context:
            certificate_chain = CmpMessageResponder.build_certificate_chain_with_rollover(issuer_credential, context)
        else:
            certificate_chain = [
                issuer_credential.get_certificate(),
                *issuer_credential.get_certificate_chain(),
            ]
        for certificate in certificate_chain:
            der_bytes = certificate.public_bytes(encoding=Encoding.DER)
            asn1_certificate, _ = decoder.decode(der_bytes, asn1Spec=rfc4210.CMPCertificate())
            cp_extra_certs.append(asn1_certificate)

        cp_body = rfc4210.PKIBody()
        key_update = context is not None and context.operation == 'keyupdate'
        body_type = 'kup' if key_update else 'cp'
        body_tag = 8 if key_update else 3
        cp_body[body_type] = rfc4210.CertRepMessage().subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, body_tag)
        )

        cert_response = rfc4210.CertResponse()
        cert_response['certReqId'] = 0

        pki_status_info = rfc4210.PKIStatusInfo()
        pki_status_info['status'] = status
        if status_text:
            pki_status_info['statusString'].append(status_text)
        cert_response['status'] = pki_status_info

        if issued_cert is not None:
            cmp_cert = rfc4210.CMPCertificate().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0)
            )

            encoded_cert = issued_cert.public_bytes(encoding=Encoding.DER)
            der_cert, _ = decoder.decode(encoded_cert, asn1Spec=rfc4210.CMPCertificate())
            cmp_cert.setComponentByName('tbsCertificate', der_cert['tbsCertificate'])
            cmp_cert.setComponentByName('signatureValue', der_cert['signatureValue'])
            cmp_cert.setComponentByName('signatureAlgorithm', der_cert['signatureAlgorithm'])
            cert_or_enc_cert = rfc4210.CertOrEncCert()
            cert_or_enc_cert['certificate'] = cmp_cert

            cert_response['certifiedKeyPair']['certOrEncCert'] = cert_or_enc_cert

        cp_body[body_type]['response'].append(cert_response)

        cp_message = rfc4210.PKIMessage()
        cp_message['header'] = cp_header
        cp_message['body'] = cp_body
        for extra_cert in cp_extra_certs:
            cp_message['extraCerts'].append(extra_cert)

        return cp_message

    @staticmethod
    def build_response(context: BaseRequestContext) -> None:
        """Respond to a CMP certification message with the issued certificate."""
        if not isinstance(context, CmpCertificateRequestContext):
            exc_msg = 'CmpCertificationResponder requires a CmpCertificateRequestContext.'
            raise TypeError(exc_msg)

        if context.issued_certificate is None:
            exc_msg = 'Issued certificate is not set in the context.'
            raise ValueError(exc_msg)

        if context.issuer_credential is None:
            exc_msg = 'Issuer credential is not set in the context.'
            raise ValueError(exc_msg)
        issuing_ca_credential = context.issuer_credential

        sender_ski = x509.SubjectKeyIdentifier.from_public_key(issuing_ca_credential.get_certificate().public_key())
        sender_kid = rfc2459.KeyIdentifier(sender_ski.digest).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 2)
        )

        pki_message = CmpCertificationResponder._build_base_cp_message(
            parsed_message=context.parsed_message,
            issued_cert=context.issued_certificate,
            sender_kid=sender_kid,
            issuer_credential=issuing_ca_credential,
            context=context,
        )
        CmpCertificationResponder._protect_and_respond(pki_message, context)


class CmpGeneralResponder(CmpMessageResponder):
    """Return domain-scoped CA discovery content in a signed genp message."""

    @staticmethod
    def build_response(context: BaseRequestContext) -> None:
        """Encode id-it-caCerts, omitting infoValue when no certificates are available."""
        if not isinstance(context, CmpGeneralRequestContext):
            msg = 'CmpGeneralResponder requires a CmpGeneralRequestContext.'
            raise TypeError(msg)
        credential = context.issuer_credential
        if credential is None:
            msg = 'CMP general response requires a signing credential.'
            raise ValueError(msg)
        certificate = credential.get_certificate()
        try:
            ski = certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        except x509.ExtensionNotFound:
            ski = x509.SubjectKeyIdentifier.from_public_key(certificate.public_key())
        kid = rfc2459.KeyIdentifier(ski.digest).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 2),
        )
        response = rfc4210.PKIMessage()
        response['header'] = CmpGeneralResponder._build_response_message_header(
            context.parsed_message,
            kid,
            certificate,
        )
        # Request generalInfo fields do not belong to support responses.
        response['header']['generalInfo'].clear()
        item = rfc4210.InfoTypeAndValue()
        item['infoType'] = CA_CERTS_OID
        if context.ca_certificates:
            certificates = univ.SequenceOf(componentType=rfc4210.CMPCertificate())
            for ca_certificate in context.ca_certificates:
                cert, _ = decoder.decode(ca_certificate.public_bytes(Encoding.DER), asn1Spec=rfc4210.CMPCertificate())
                certificates.append(cert)
            item['infoValue'] = encoder.encode(certificates)
        # pyasn1-modules calls the RFC genp choice 'gen'; its wire tag is [22].
        response['body']['gen'].append(item)
        for signer_certificate in dict.fromkeys([certificate, *credential.get_certificate_chain()]):
            cert, _ = decoder.decode(signer_certificate.public_bytes(Encoding.DER), asn1Spec=rfc4210.CMPCertificate())
            response['extraCerts'].append(cert)
        response = CmpGeneralResponder._sign_pki_message(response, context)
        context.http_response_status = 200
        context.http_response_content_type = 'application/pkixcmp'
        context.http_response_content = encoder.encode(response)


class CmpTransactionResponder(CmpMessageResponder):
    """Respond to CMP delayed-delivery transaction states and polling."""

    @staticmethod
    def _resolve_issuer_credential(
        context: CmpCertificateRequestContext | CmpPollRequestContext,
    ) -> CredentialModel | None:
        if context.issuer_credential is not None:
            return context.issuer_credential

        transaction_record = cast('CmpTransactionModel | None', getattr(context, 'cmp_transaction', None))
        if transaction_record is not None and transaction_record.issuer_credential is not None:
            return transaction_record.issuer_credential

        if context.domain is None or context.domain.issuing_ca is None:
            return None
        return context.domain.issuing_ca.get_credential()

    @staticmethod
    def _build_sender_kid(credential: CredentialModel | None) -> rfc2459.KeyIdentifier:
        if credential is None:
            return rfc2459.KeyIdentifier(b'').subtype(explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 2))

        sender_ski = x509.SubjectKeyIdentifier.from_public_key(credential.get_certificate().public_key())
        return rfc2459.KeyIdentifier(sender_ski.digest).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 2)
        )

    @staticmethod
    def _protect_pki_message(
        pki_message: rfc4210.PKIMessage,
        *,
        context: CmpCertificateRequestContext | CmpPollRequestContext,
    ) -> rfc4210.PKIMessage:
        if context.cmp_shared_secret:
            return CmpTransactionResponder._add_protection_shared_secret(
                pki_message=pki_message,
                context=context,
            )
        return CmpTransactionResponder._sign_pki_message(
            pki_message=pki_message,
            context=context,
        )

    @staticmethod
    def _build_pollrep_message(
        *,
        context: CmpPollRequestContext,
        detail: str,
        check_after_seconds: int,
    ) -> rfc4210.PKIMessage:
        sender_kid = CmpTransactionResponder._build_sender_kid(None)
        signer_credential = context.owner_credential or CmpTransactionResponder._resolve_issuer_credential(context)
        if signer_credential is not None:
            sender_kid = CmpTransactionResponder._build_sender_kid(signer_credential)
            issuer_cert = signer_credential.get_certificate()
        else:
            issuer_cert = None

        pollrep_header = CmpTransactionResponder._build_response_message_header(
            serialized_pyasn1_message=context.parsed_message,
            sender_kid=sender_kid,
            issuer_cert=issuer_cert,
        )

        pollrep_body = rfc4210.PKIBody()
        pollrep_body['pollRep'] = rfc4210.PollRepContent().subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 26)
        )

        cert_req = rfc4210.PollRepContent().componentType.clone()
        cert_req['certReqId'] = int(context.poll_cert_req_id or 0)
        cert_req['checkAfter'] = int(check_after_seconds)
        if detail:
            cert_req['reason'].append(detail)
        pollrep_body['pollRep'].append(cert_req)

        pollrep_message = rfc4210.PKIMessage()
        pollrep_message['header'] = pollrep_header
        pollrep_message['body'] = pollrep_body
        return pollrep_message

    @staticmethod
    def _build_transaction_result_message(
        *,
        context: CmpCertificateRequestContext | CmpPollRequestContext,
        issued_cert: x509.Certificate | None,
        status: int,
        status_text: str,
    ) -> rfc4210.PKIMessage | None:
        issuing_ca_credential = CmpTransactionResponder._resolve_issuer_credential(context)
        if issuing_ca_credential is None:
            return None

        if context.operation == 'initialization':
            signer_credential = context.owner_credential or issuing_ca_credential
            sender_kid = CmpTransactionResponder._build_sender_kid(signer_credential)
            return CmpInitializationResponder._build_base_ip_message(  # noqa: SLF001
                parsed_message=context.parsed_message,
                issued_cert=issued_cert,
                sender_kid=sender_kid,
                issuer_credential=issuing_ca_credential,
                signer_credential=signer_credential,
                status=status,
                status_text=status_text,
                context=context,
            )

        if context.operation in ('certification', 'keyupdate'):
            sender_kid = CmpTransactionResponder._build_sender_kid(issuing_ca_credential)
            return CmpCertificationResponder._build_base_cp_message(  # noqa: SLF001
                parsed_message=context.parsed_message,
                issued_cert=issued_cert,
                sender_kid=sender_kid,
                issuer_credential=issuing_ca_credential,
                status=status,
                status_text=status_text,
                context=context,
            )

        return None

    @staticmethod
    def _detail_for_transaction_status(transaction_record: CmpTransactionModel) -> tuple[int, str]:
        if transaction_record.status in {
            CmpTransactionModel.Status.PROCESSING,
            CmpTransactionModel.Status.WAITING,
        }:
            detail = transaction_record.detail or 'Enrollment request pending workflow processing.'
            return 3, detail

        if transaction_record.status == CmpTransactionModel.Status.REJECTED:
            return 2, transaction_record.detail or 'Enrollment request rejected.'
        if transaction_record.status == CmpTransactionModel.Status.CANCELLED:
            return 2, transaction_record.detail or 'Enrollment request cancelled.'
        if transaction_record.status == CmpTransactionModel.Status.FAILED:
            return 2, transaction_record.detail or 'Enrollment request failed.'

        return 2, transaction_record.detail or f'Unsupported CMP transaction state: {transaction_record.status}.'

    @staticmethod
    def respond_if_needed(context: BaseRequestContext) -> bool:  # noqa: C901, PLR0911
        """Build a CMP response for delayed-delivery waiting, polling, or terminal transaction states."""
        if isinstance(context, CmpPollRequestContext):
            transaction_record = context.cmp_transaction
            if transaction_record is None:
                return False

            if context.issued_certificate is not None:
                pki_message = CmpTransactionResponder._build_transaction_result_message(
                    context=context,
                    issued_cert=context.issued_certificate,
                    status=0,
                    status_text='',
                )
            elif transaction_record.status in {
                CmpTransactionModel.Status.PROCESSING,
                CmpTransactionModel.Status.WAITING,
            }:
                pki_message = CmpTransactionResponder._build_pollrep_message(
                    context=context,
                    detail=transaction_record.detail,
                    check_after_seconds=transaction_record.check_after_seconds,
                )
            else:
                status, detail = CmpTransactionResponder._detail_for_transaction_status(transaction_record)
                context.request_failed = status == 2  # noqa: PLR2004 - CMP rejection status.
                pki_message = CmpTransactionResponder._build_transaction_result_message(
                    context=context,
                    issued_cert=None,
                    status=status,
                    status_text=detail,
                )

            if pki_message is None:
                return False

            if context.operation == 'keyupdate' and pki_message['body'].getName() == 'kup':
                # The final delayed response refers to the original enrollment request (§4.4).
                original, _ = decoder.decode(bytes(transaction_record.request_der), asn1Spec=rfc4210.PKIMessage())
                nonce = original['header']['senderNonce'].asOctets()
                pki_message['header']['recipNonce'] = nonce
                if context.issued_certificate is not None:
                    CmpCertificationResponder._protect_and_respond(pki_message, context)  # noqa: SLF001
                    return True

            pki_message = CmpTransactionResponder._protect_pki_message(pki_message, context=context)
            context.http_response_status = 200
            context.http_response_content = encoder.encode(pki_message)
            context.http_response_content_type = 'application/pkixcmp'
            return True

        if not isinstance(context, CmpCertificateRequestContext):
            return False

        transaction_record = context.cmp_transaction
        if transaction_record is None:
            return False
        if context.issued_certificate is not None:
            return False

        status, detail = CmpTransactionResponder._detail_for_transaction_status(transaction_record)
        context.request_failed = status == 2  # noqa: PLR2004 - CMP rejection status.
        pki_message = CmpTransactionResponder._build_transaction_result_message(
            context=context,
            issued_cert=None,
            status=status,
            status_text=detail,
        )
        if pki_message is None:
            return False

        pki_message = CmpTransactionResponder._protect_pki_message(pki_message, context=context)
        context.http_response_status = 200
        context.http_response_content = encoder.encode(pki_message)
        context.http_response_content_type = 'application/pkixcmp'
        return True


class CmpRevocationResponder(CmpMessageResponder):
    """Respond to a CMP revocation request (RR) with the revocation response (RP)."""

    @staticmethod
    def _build_base_rp_message(
        parsed_message: rfc4210.PKIMessage,
        issuer_credential: CredentialModel,
        sender_kid: rfc2459.KeyIdentifier,
        context: BaseRequestContext | None = None,
    ) -> rfc4210.PKIMessage:
        """Builds the CR response message (without the protection)."""
        rp_header = CmpRevocationResponder._build_response_message_header(
            serialized_pyasn1_message=parsed_message,
            sender_kid=sender_kid,
            issuer_cert=issuer_credential.get_certificate(),
        )

        rp_extra_certs = univ.SequenceOf()

        if context:
            certificate_chain = CmpMessageResponder.build_certificate_chain_with_rollover(issuer_credential, context)
        else:
            certificate_chain = [
                issuer_credential.get_certificate(),
                *issuer_credential.get_certificate_chain(),
            ]
        for certificate in certificate_chain:
            der_bytes = certificate.public_bytes(encoding=Encoding.DER)
            asn1_certificate, _ = decoder.decode(der_bytes, asn1Spec=rfc4210.CMPCertificate())
            rp_extra_certs.append(asn1_certificate)

        rp_body = rfc4210.PKIBody()
        rp_body['rp'] = rfc4210.RevRepContent().subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 12)
        )
        # TODO(AlexHx8472): Add TLS Server Certificate Root CA  # noqa: FIX002

        pki_status_info = rfc4210.PKIStatusInfo()
        pki_status_info['status'] = 0
        rp_body['rp']['status'].append(pki_status_info)

        rp_message = rfc4210.PKIMessage()
        rp_message['header'] = rp_header
        rp_message['body'] = rp_body
        for extra_cert in rp_extra_certs:
            rp_message['extraCerts'].append(extra_cert)

        return rp_message

    @staticmethod
    def build_response(context: BaseRequestContext) -> None:
        """Respond to a CMP revocation message with the revocation response."""
        if not isinstance(context, CmpRevocationRequestContext):
            exc_msg = 'CmpRevocationResponder requires a CmpRevocationRequestContext.'
            raise TypeError(exc_msg)

        if context.issuer_credential is None:
            exc_msg = 'Issuer credential is not set in the context.'
            raise ValueError(exc_msg)
        issuing_ca_credential = context.issuer_credential

        sender_ski = x509.SubjectKeyIdentifier.from_public_key(issuing_ca_credential.get_certificate().public_key())
        sender_kid = rfc2459.KeyIdentifier(sender_ski.digest).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 2)
        )
        pki_message = CmpRevocationResponder._build_base_rp_message(
            parsed_message=context.parsed_message,
            sender_kid=sender_kid,
            issuer_credential=issuing_ca_credential,
            context=context,
        )
        pki_message = CmpRevocationResponder._sign_pki_message(pki_message=pki_message, context=context)

        encoded_message = encoder.encode(pki_message)

        context.http_response_status = 200
        context.http_response_content = encoded_message
        context.http_response_content_type = 'application/pkixcmp'


class CmpPkiConfResponder(CmpMessageResponder):
    """Respond to a CMP certificate confirmation message (certConf) with a pkiConf.

    Per RFC 9483 Section 4.1.1 and RFC 4210 Section 5.3.17/5.3.18:
    - On receipt of a valid certConf the PKI management entity MUST reply
      with a pkiConf whose body contains NULL.
    - The same protection scheme (MAC or signature) as the first response
      message of the PKI management operation MUST be used (RFC 9483 Section
      3.2), so we reuse the existing _add_protection_shared_secret /
      _sign_pki_message helpers.
    - extraCerts MAY be omitted for pkiConf to reduce message size
      (RFC 9483 Section 3.3).
    """

    @staticmethod
    def _build_base_pkiconf_message(
        parsed_message: rfc4210.PKIMessage,
        sender_kid: rfc2459.KeyIdentifier,
        issuer_cert: x509.Certificate | None,
    ) -> rfc4210.PKIMessage:
        """Build the pkiConf response message body (without protection).

        :param parsed_message: The incoming certConf PKIMessage whose header
            fields (transactionID, senderNonce …) are echoed back.
        :param sender_kid: SubjectKeyIdentifier of the signing credential.
        :param issuer_cert: Certificate of the signer; may be None when
            MAC-based protection is used.
        :returns: An unsigned/unprotected pkiConf PKIMessage.
        """
        pkiconf_header = CmpPkiConfResponder._build_response_message_header(
            serialized_pyasn1_message=parsed_message,
            sender_kid=sender_kid,
            issuer_cert=issuer_cert,
        )

        pkiconf_body = rfc4210.PKIBody()
        pkiconf_val = pkiconf_body.componentType.getTypeByPosition(19).clone()
        pkiconf_body.setComponentByPosition(19, pkiconf_val)

        pkiconf_message = rfc4210.PKIMessage()
        pkiconf_message['header'] = pkiconf_header
        pkiconf_message['body'] = pkiconf_body
        return pkiconf_message

    @staticmethod
    def build_response(context: BaseRequestContext) -> None:
        """Respond to a certConf message with a pkiConf."""
        if not isinstance(context, CmpCertConfRequestContext):
            exc_msg = 'CmpPkiConfResponder requires a CmpCertConfRequestContext.'
            raise TypeError(exc_msg)

        if context.issuer_credential is not None:
            signer_credential = context.owner_credential or context.issuer_credential
            issuer_cert: x509.Certificate | None = signer_credential.get_certificate()
        elif context.domain is not None and context.domain.issuing_ca is not None:
            _credential = context.domain.issuing_ca.get_credential()
            signer = context.owner_credential or _credential
            # Keyless RA CAs only have the upstream CA certificate (MAC protection needs no key).
            issuer_cert = (
                signer.get_certificate() if signer is not None else context.domain.issuing_ca.get_certificate()
            )
            if issuer_cert is None:
                exc_msg = 'Issuing CA has no credential for pkiConf response.'
                raise ValueError(exc_msg)
        else:
            exc_msg = 'Cannot determine issuing CA credential for pkiConf response.'
            raise ValueError(exc_msg)

        if issuer_cert is None:
            exc_msg = 'Issuing CA has no certificate for pkiConf response.'
            raise ValueError(exc_msg)

        sender_ski = x509.SubjectKeyIdentifier.from_public_key(issuer_cert.public_key())
        sender_kid = rfc2459.KeyIdentifier(sender_ski.digest).subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 2)
        )

        pki_message = CmpPkiConfResponder._build_base_pkiconf_message(
            parsed_message=context.parsed_message,
            sender_kid=sender_kid,
            issuer_cert=issuer_cert,
        )

        if context.cmp_shared_secret:
            pki_message = CmpPkiConfResponder._add_protection_shared_secret(pki_message=pki_message, context=context)
        else:
            pki_message = CmpPkiConfResponder._sign_pki_message(pki_message=pki_message, context=context)

        encoded_message = encoder.encode(pki_message)

        cert_accepted = context.cert_conf_status in (0, None)
        if cert_accepted and context.device and context.device.onboarding_config:
            retire_onboarding_secrets(context.device.onboarding_config)
            CmpPkiConfResponder.logger.info(
                'Device %s marked as ONBOARDED after successful certConf.',
                context.device,
            )

        context.http_response_status = 200
        context.http_response_content = encoded_message
        context.http_response_content_type = 'application/pkixcmp'


class CmpErrorMessageResponder(CmpMessageResponder):
    """Respond to a CMP message with an error."""

    @staticmethod
    def _get_response_type_for_operation(operation: str | None) -> tuple[str, int]:
        """Get the PKIBody type for the given CMP operation."""
        if operation == 'initialization':
            return 'ip', 1  # IP
        if operation == 'certification':
            return 'cp', 3  # CP
        if operation == 'revocation':
            return 'rp', 12  # RP
        return 'error', 23  # ErrorMsgContent (default for unknown operations)

    @staticmethod
    def _build_base_err_message(
        parsed_message: rfc4210.PKIMessage,
        issuer_credential: CredentialModel | None,
        sender_kid: rfc2459.KeyIdentifier,
        context: CmpBaseRequestContext,
    ) -> rfc4210.PKIMessage:
        """Builds the CR response message (without the protection)."""
        if (
            isinstance(context, CmpCertificateRequestContext)
            and context.operation == 'keyupdate'
            and context.cmp_key_update_authenticated
            and issuer_credential is not None
        ):
            rejection = CmpCertificationResponder._build_base_cp_message(  # noqa: SLF001
                parsed_message,
                None,
                issuer_credential,
                sender_kid,
                status=2,
                status_text=context.error_details or 'CMP key update rejected.',
                context=context,
            )
            rejection['header']['generalInfo'].clear()
            if context.error_code is not None:
                rejection['body']['kup']['response'][0]['status']['failInfo'] = univ.BitString(
                    '0' * int(context.error_code) + '1',
                )
            return rejection

        err_header = CmpErrorMessageResponder._build_response_message_header(
            serialized_pyasn1_message=parsed_message,
            sender_kid=sender_kid,
            issuer_cert=issuer_credential.get_certificate() if issuer_credential is not None else None,
        )
        # Never echo request-only generalInfo in an error response.
        err_header['generalInfo'].clear()

        cp_extra_certs = univ.SequenceOf()

        certificate_chain = []
        if issuer_credential is not None:
            certificate_chain = [
                issuer_credential.get_certificate(),
                *issuer_credential.get_certificate_chain(),
            ]
        for certificate in certificate_chain:
            der_bytes = certificate.public_bytes(encoding=Encoding.DER)
            asn1_certificate, _ = decoder.decode(der_bytes, asn1Spec=rfc4210.CMPCertificate())
            cp_extra_certs.append(asn1_certificate)

        err_body = rfc4210.PKIBody()
        bt_str = 'error'
        err_body[bt_str] = rfc4210.ErrorMsgContent().subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 23)
        )

        pki_status_info = rfc4210.PKIStatusInfo()
        pki_status_info['status'] = 2  # rejection
        pki_status_info['statusString'].append(context.error_details or 'An error occurred processing the CMP request.')
        if context.error_code is not None:  # and context.error_code < 32:  # failInfo is a BIT STRING of size 32
            CmpErrorMessageResponder.logger.warning(
                f'Adding CMP error code {context.error_code} to response as failInfo BIT STRING.'
            )
            bit_str = '0' * context.error_code + '1'
            CmpErrorMessageResponder.logger.warning(bit_str)
            pki_status_info['failInfo'] = univ.BitString(bit_str)
        err_body[bt_str]['pKIStatusInfo'] = pki_status_info

        err_message = rfc4210.PKIMessage()
        err_message['header'] = err_header
        err_message['body'] = err_body
        for extra_cert in cp_extra_certs:
            err_message['extraCerts'].append(extra_cert)

        return err_message

    @staticmethod
    def _build_response(context: BaseRequestContext) -> None:
        """Respond to a CMP message with an error."""
        if not isinstance(context, CmpBaseRequestContext):
            exc_msg = 'CmpErrorMessageResponder requires a CmpBaseRequestContext.'
            raise TypeError(exc_msg)

        issuing_ca_credential = context.issuer_credential
        if not issuing_ca_credential and context.domain:
            try:
                issuing_ca_credential = context.domain.get_issuing_ca_or_value_error().credential
            except ValueError:
                issuing_ca_credential = None

        if not issuing_ca_credential:
            # TODO(Air): Is it OK to put an empty KID if CA unavailable?  # noqa: FIX002
            sender_kid = rfc2459.KeyIdentifier(b'').subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 2)
            )
        else:
            sender_ski = x509.SubjectKeyIdentifier.from_public_key(issuing_ca_credential.get_certificate().public_key())
            sender_kid = rfc2459.KeyIdentifier(sender_ski.digest).subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 2)
            )

        pki_message = CmpErrorMessageResponder._build_base_err_message(
            parsed_message=context.parsed_message,
            sender_kid=sender_kid,
            issuer_credential=issuing_ca_credential,
            context=context,
        )
        if context.operation == 'getcacerts' or context.cmp_authenticated:
            if context.cmp_shared_secret:
                pki_message = CmpErrorMessageResponder._add_protection_shared_secret(
                    pki_message=pki_message, context=context
                )
            else:
                pki_message = CmpErrorMessageResponder._sign_pki_message(pki_message=pki_message, context=context)
        else:
            # An unauthenticated request must never cause a CA-key signature.
            # An unsigned error still gives the client a parseable CMP response.
            pki_message['header']['generalInfo'].clear()
            pki_message['header']['protectionAlg'] = univ.noValue

        encoded_message = encoder.encode(pki_message)

        context.http_response_status = 200
        context.http_response_content = encoded_message
        context.http_response_content_type = 'application/pkixcmp'

    @staticmethod
    def build_response(context: BaseRequestContext) -> None:
        """Respond to a CMP message with an error."""
        context.request_failed = True
        try:
            CmpErrorMessageResponder._build_response(context)
        except Exception:  # noqa: BLE001
            exc_msg = 'Error building CMP error response'
            CmpErrorMessageResponder.logger.exception(exc_msg)
            context.http_response_status = context.http_response_status or 500
            context.http_response_content = (
                context.http_response_content or 'An error occurred processing the CMP request.'
            )
            if isinstance(context, HttpBaseRequestContext):
                context.http_response_content_type = 'text/plain'
