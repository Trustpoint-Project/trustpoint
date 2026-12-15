# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Configuration services of the SCEP server: enabling a domain and provisioning the dedicated server credential."""

from __future__ import annotations

import datetime as dt
import logging
from typing import TYPE_CHECKING
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import rsa
from django.db import DatabaseError, transaction
from django.db.models import Q
from django.db.models.deletion import ProtectedError
from trustpoint_core.oid import SignatureSuite

from crypto.application.service import TrustpointCryptoBackend
from crypto.domain.errors import CryptoError
from crypto.domain.policies import KeyPolicy, KeyUsage, SigningExecutionMode
from crypto.domain.specs import RsaKeySpec
from crypto.models import CryptoManagedKeyModel
from management.models import SecurityConfig
from onboarding.enums import NoOnboardingPkiProtocol
from pki.models import CaModel
from pki.models.credential import CredentialModel
from pki.security_policy import (
    CryptographicPolicy,
    CryptographicPolicyError,
    enforce_cryptographic_policy,
    public_key_facts,
    signature_facts,
)
from pki.util.x509 import _unwrap_mldsa_managed_key, validate_certificate_signing_private_key
from scep.models import ScepServerConfigModel

if TYPE_CHECKING:
    from cryptography.hazmat.primitives import hashes

    from pki.models import DomainModel

logger = logging.getLogger(__name__)

SERVER_KEY_BITS = 2048
SERVER_CERT_VALIDITY = dt.timedelta(days=3 * 365)
SERVER_CERT_RENEW_BEFORE = dt.timedelta(days=30)

LOCAL_CA_TYPES = frozenset(
    {
        CaModel.CaTypeChoice.AUTOGEN_ROOT,
        CaModel.CaTypeChoice.AUTOGEN,
        CaModel.CaTypeChoice.LOCAL_UNPROTECTED,
        CaModel.CaTypeChoice.LOCAL_PKCS11,
        CaModel.CaTypeChoice.SELF_SIGNED,
    }
)


class ScepConfigurationError(Exception):
    """SCEP cannot be enabled or served for the domain."""


def get_local_issuing_ca(domain: DomainModel) -> CaModel:
    """Return the domain's issuing CA; SCEP only issues through locally managed CAs."""
    ca = domain.issuing_ca
    if ca is None:
        msg = 'The domain has no issuing CA.'
        raise ScepConfigurationError(msg)
    if ca.ca_type not in LOCAL_CA_TYPES:
        msg = 'SCEP is only supported for locally managed issuing CAs.'
        raise ScepConfigurationError(msg)
    credential = ca.get_credential()
    if credential is None:
        msg = 'The issuing CA has no credential.'
        raise ScepConfigurationError(msg)
    cert = credential.get_certificate()
    now = dt.datetime.now(dt.UTC)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        msg = 'The issuing CA certificate is not currently valid.'
        raise ScepConfigurationError(msg)
    return ca


def _issue_server_certificate(
    domain: DomainModel,
    public_key: rsa.RSAPublicKey,
    *,
    validity: dt.timedelta,
) -> x509.Certificate:
    """Sign the SCEP server certificate (digitalSignature + keyEncipherment) with the domain CA."""
    ca = get_local_issuing_ca(domain)
    issuing_credential = ca.get_credential()
    if issuing_credential is None:
        msg = 'The issuing CA has no credential.'
        raise ScepConfigurationError(msg)
    issuer_cert = issuing_credential.get_certificate()
    suite = SignatureSuite.from_certificate(issuer_cert)
    hash_enum = suite.algorithm_identifier.hash_algorithm
    hash_algorithm: hashes.HashAlgorithm | None = hash_enum.hash_algorithm() if hash_enum is not None else None

    now = dt.datetime.now(dt.UTC)
    not_before = now - dt.timedelta(minutes=5)
    not_after = min(not_before + validity, issuer_cert.not_valid_after_utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, f'Trustpoint SCEP Server ({domain.unique_name})')])
        )
        .issuer_name(issuer_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_cert.public_key()),  # type: ignore[arg-type]
            critical=False,
        )
    )
    signing_key = validate_certificate_signing_private_key(
        _unwrap_mldsa_managed_key(issuing_credential.get_private_key())
    )
    return builder.sign(private_key=signing_key, algorithm=hash_algorithm)  # type: ignore[arg-type]


def _require_rsa_public_key(public_key: object) -> rsa.RSAPublicKey:
    """Return the public key as an RSA key or reject unsupported backend output."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return public_key
    msg = 'The configured crypto backend did not return an RSA SCEP server key.'
    raise ScepConfigurationError(msg)


def provision_server_credential(domain: DomainModel) -> CredentialModel:
    """Generate a new dedicated RSA server credential for the domain and store it."""
    ca = get_local_issuing_ca(domain)
    issuing_credential = ca.get_credential()
    if issuing_credential is None:
        msg = 'The issuing CA has no credential.'
        raise ScepConfigurationError(msg)
    try:
        policy = SecurityConfig.get_single()
    except (SecurityConfig.DoesNotExist, SecurityConfig.MultipleObjectsReturned) as exc:
        msg = 'Exactly one security policy is required for SCEP server credentials.'
        raise ScepConfigurationError(msg) from exc
    if policy.rsa_minimum_key_size is None:
        msg = 'The security policy prohibits the RSA key required for SCEP.'
        raise ScepConfigurationError(msg)
    key_size = max(SERVER_KEY_BITS, policy.rsa_minimum_key_size)
    validity = SERVER_CERT_VALIDITY
    if policy.max_cert_validity_days is not None:
        validity = min(validity, dt.timedelta(days=policy.max_cert_validity_days))
    if validity <= dt.timedelta(minutes=5):
        msg = 'The certificate lifetime policy is too short for SCEP server credentials.'
        raise ScepConfigurationError(msg)
    backend = TrustpointCryptoBackend()
    try:
        key_ref = backend.generate_managed_key(
            alias=f'scep-server/{domain.unique_name}/{uuid4().hex}',
            key_spec=RsaKeySpec(key_size=key_size),
            policy=KeyPolicy(
                usages=frozenset({KeyUsage.SIGN, KeyUsage.VERIFY, KeyUsage.ENCRYPT, KeyUsage.DECRYPT}),
                signing_execution_mode=SigningExecutionMode.ALLOW_APPLICATION_HASH,
            ),
        )
    except CryptoError as exc:
        raise ScepConfigurationError(str(exc)) from exc
    try:
        managed_key = CryptoManagedKeyModel.objects.get(pk=key_ref.id)
        public_key = _require_rsa_public_key(backend.get_public_key(key_ref))
        certificate = _issue_server_certificate(domain, public_key, validity=validity)
        try:
            enforce_cryptographic_policy(
                CryptographicPolicy.from_config(policy),
                key=public_key_facts(public_key),
                signature=signature_facts(certificate),
            )
        except CryptographicPolicyError as exc:
            raise ScepConfigurationError(str(exc)) from exc
        return CredentialModel.save_managed_key_credential(
            certificate=certificate,
            certificate_chain=[issuing_credential.get_certificate(), *issuing_credential.get_certificate_chain()],
            credential_type=CredentialModel.CredentialTypeChoice.SCEP_SERVER,
            managed_key=managed_key,
        )
    except Exception:
        try:
            backend.destroy_managed_key(key_ref)
        except (CryptoError, DatabaseError, RuntimeError, TypeError, ValueError):
            logger.warning('Failed to clean up generated SCEP server key after provisioning failure.', exc_info=True)
        raise


def server_credential_is_usable(config: ScepServerConfigModel) -> bool:
    """Check whether the SCEP server credential is still usable."""
    credential = config.server_credential

    if credential is None or credential.certificate is None:
        return False

    cert = credential.get_certificate()

    now = dt.datetime.now(dt.UTC)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        return False

    issuing_credential = get_local_issuing_ca(config.domain).get_credential()

    if issuing_credential is None:
        return False
    issuer_cert = issuing_credential.get_certificate()
    try:
        cert.verify_directly_issued_by(issuer_cert)
    except (InvalidSignature, ValueError, TypeError):
        return False
    # Chain order differs between credential creation paths, so compare the certificates as a set.
    chain = credential.get_certificate_chain()
    expected_chain = [issuer_cert, *issuing_credential.get_certificate_chain()]
    if len(chain) != len(expected_chain) or set(chain) != set(expected_chain):
        return False
    # A CA nearing expiry cannot extend a server certificate already capped at its expiry.
    return not (
        cert.not_valid_after_utc - now < SERVER_CERT_RENEW_BEFORE
        and cert.not_valid_after_utc < issuer_cert.not_valid_after_utc
    )


def scep_permitted_by_security_config() -> bool:
    """SCEP is enabled like the other protocols: through the SecurityConfig allow-list."""
    try:
        cfg = SecurityConfig.get_single()
    except (SecurityConfig.DoesNotExist, SecurityConfig.MultipleObjectsReturned):
        return False
    return NoOnboardingPkiProtocol.SCEP.value in (cfg.permitted_no_onboarding_pki_protocols or [])


def _discard_displaced_credential(credential_id: int) -> None:
    """Remove a displaced SCEP key only if no configuration still references it."""
    if ScepServerConfigModel.objects.filter(
        Q(server_credential_id=credential_id) | Q(previous_server_credential_id=credential_id)
    ).exists():
        return
    credential = (
        CredentialModel.objects.select_related('managed_private_key')
        .filter(pk=credential_id, credential_type=CredentialModel.CredentialTypeChoice.SCEP_SERVER)
        .first()
    )
    if credential is None:
        return
    managed_key = credential.managed_private_key
    try:
        credential.delete()
    except ProtectedError:
        # A separate application reference still owns this credential.
        return
    if managed_key is not None:
        try:
            TrustpointCryptoBackend().destroy_managed_key(managed_key.to_managed_key_ref())
        except (CryptoError, DatabaseError, RuntimeError, TypeError, ValueError):
            logger.warning('Failed to destroy displaced SCEP server managed key.', exc_info=True)


def ensure_server_credential(domain: DomainModel) -> CredentialModel:
    """Return the SCEP server credential, provisioning it when missing or expiring."""
    from pki.models import DomainModel as DomainModelCls  # noqa: PLC0415

    get_local_issuing_ca(domain)

    config = ScepServerConfigModel.objects.filter(domain=domain).first()
    if config is not None and server_credential_is_usable(config):
        credential = config.server_credential
        if credential is not None:
            return credential

    with transaction.atomic():
        locked_domain = DomainModelCls.objects.select_for_update().get(pk=domain.pk)

        config, _ = ScepServerConfigModel.objects.get_or_create(
            domain=locked_domain,
        )

        if not server_credential_is_usable(config):
            displaced_id = config.previous_server_credential_id
            replacement = provision_server_credential(locked_domain)
            config.previous_server_credential = config.server_credential
            config.previous_server_credential_until = (
                dt.datetime.now(dt.UTC) + SERVER_CERT_RENEW_BEFORE if config.server_credential_id else None
            )
            config.server_credential = replacement
            config.save(
                update_fields=[
                    'server_credential',
                    'previous_server_credential',
                    'previous_server_credential_until',
                ]
            )
            if displaced_id is not None:
                transaction.on_commit(lambda: _discard_displaced_credential(displaced_id), robust=True)

        credential = config.server_credential

    if credential is None:
        msg = 'Failed to provision SCEP server credential.'
        raise ScepConfigurationError(msg)

    return credential


def get_serving_credential(domain: DomainModel) -> CredentialModel | None:
    """Return the server credential if the SecurityConfig permits SCEP and the domain can serve it."""
    if not domain.is_active or not scep_permitted_by_security_config():
        return None
    if domain.issuing_ca is None or domain.issuing_ca.ca_type not in LOCAL_CA_TYPES:
        return None
    try:
        return ensure_server_credential(domain)
    except ScepConfigurationError:
        return None
