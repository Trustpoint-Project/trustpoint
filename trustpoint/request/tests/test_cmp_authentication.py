# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Unit tests for CMP authentication components."""

from __future__ import annotations

from unittest.mock import Mock, patch

import pytest
from cryptography.hazmat.primitives import hashes
from trustpoint_core.oid import HashAlgorithm

from aoki.views import AokiServiceMixin
from onboarding.enums import OnboardingProtocol
from pki.models import IssuedCredentialModel
from request.authentication.cmp import CmpCertConfAuthentication
from request.message_responder.cmp import CmpMessageResponder, CmpPkiConfResponder
from request.operation_processor.sign import GenericSigner
from request.request_context import CmpCertConfRequestContext
from request.security_hardening import _configure_aoki_pkiconf_signer


class TestCmpCertConfAuthentication:
    """Tests for certConf credential resolution in CMP authentication."""

    def test_authenticate_uses_declared_hash_alg_to_resolve_credential(self) -> None:
        """CertConf hashAlg must drive certificate-hash matching when provided."""
        cert_der = b'certificate-der-bytes'
        digest = hashes.Hash(hashes.SHA384())
        digest.update(cert_der)
        cert_hash = digest.finalize()

        context = CmpCertConfRequestContext(
            operation='certconf',
            cert_hash=cert_hash,
            cert_hash_algorithm_oid=HashAlgorithm.SHA384.dotted_string,
        )

        domain = Mock(unique_name='test-domain')
        device = Mock()
        credential = Mock()
        credential.get_certificate.return_value = Mock(public_bytes=Mock(return_value=cert_der))
        issued_cred = Mock(domain=domain, device=device, credential=credential)

        queryset = Mock()
        queryset.iterator.return_value = [issued_cred]
        with (
            patch.object(IssuedCredentialModel.objects, 'select_related', return_value=queryset),
            patch.object(AokiServiceMixin, 'get_domain_based_owner_credential', return_value=None),
        ):
            CmpCertConfAuthentication().authenticate(context)

        assert context.domain is domain
        assert context.device is device

    def test_authenticate_requires_hash_alg_for_no_implicit_hash_signature(self) -> None:
        """CertConf without hashAlg must be rejected for no-implicit-digest signature suites."""
        cert_hash = bytes.fromhex('aa' * 32)
        context = CmpCertConfRequestContext(operation='certconf', cert_hash=cert_hash)

        credential = Mock()
        credential.get_certificate.return_value = Mock()
        issued_cred = Mock(domain=Mock(unique_name='test-domain'), device=Mock(), credential=credential)

        queryset = Mock()
        queryset.select_related.return_value.first.return_value = issued_cred

        with (
            patch.object(IssuedCredentialModel.objects, 'filter', return_value=queryset),
            patch('request.cert_conf.SignatureSuite.from_certificate') as suite_mock,
        ):
            suite_mock.return_value = Mock(algorithm_identifier=Mock(hash_algorithm=None))
            with pytest.raises(ValueError, match='hashAlg is required'):
                CmpCertConfAuthentication().authenticate(context)


@pytest.mark.parametrize('has_owner', [True, False])
def test_certconf_uses_resolved_domain_owner_when_available(*, has_owner: bool) -> None:
    """Use the issued credential's domain for DevOwner signing; preserve the CA fallback."""
    domain = Mock(unique_name='tenant-domain')
    device = Mock()
    issued = Mock(
        domain=domain,
        device=device,
        issued_credential_type=IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
    )
    owner = Mock() if has_owner else None
    context = CmpCertConfRequestContext(
        operation='initialization',
        cert_hash=b'confirmed-certificate-hash',
        domain_str='.aoki',
    )
    with (
        patch.object(CmpCertConfAuthentication, '_resolve_issued_credential_by_cert_hash', return_value=issued),
        patch.object(AokiServiceMixin, 'get_domain_based_owner_credential', return_value=owner) as resolve_owner,
    ):
        CmpCertConfAuthentication().authenticate(context)
    resolve_owner.assert_called_once_with(domain)
    assert context.domain is domain
    assert context.device is device
    assert context.owner_credential is owner
    assert context.is_aoki is has_owner


def test_certconf_without_domain_preserves_fallback() -> None:
    """A missing domain must not fabricate an AOKI owner credential."""
    context = CmpCertConfRequestContext(operation='certconf', cert_hash=b'confirmed-certificate-hash')
    with patch.object(
        CmpCertConfAuthentication,
        '_resolve_issued_credential_by_cert_hash',
        return_value=Mock(domain=None, device=None),
    ):
        CmpCertConfAuthentication().authenticate(context)
    assert context.owner_credential is None
    assert context.is_aoki is False


@pytest.mark.parametrize('has_owner', [True, False])
def test_resolved_owner_protects_pkiconf_header_and_signature(*, has_owner: bool) -> None:
    """Carry the selected trust anchor from authentication into the pkiConf signer."""
    from request.tests.test_est_client import certificate_and_csr

    _, certificate, _ = certificate_and_csr()
    issuer = Mock(name='independent-issuing-ca')
    owner = Mock(name='domain-devowner') if has_owner else None
    signer = owner or issuer
    signer.get_certificate.return_value = certificate
    device = Mock(onboarding_config=None)
    issued = Mock(
        domain=Mock(unique_name='tenant-domain'),
        device=device,
        issued_credential_type=IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
    )
    context = CmpCertConfRequestContext(
        operation='initialization',
        cert_hash=b'confirmed-certificate-hash',
        issuer_credential=issuer,
    )
    with (
        patch.object(CmpCertConfAuthentication, '_resolve_issued_credential_by_cert_hash', return_value=issued),
        patch.object(AokiServiceMixin, 'get_domain_based_owner_credential', return_value=owner),
        patch.object(
            CmpPkiConfResponder, '_build_base_pkiconf_message', return_value={'header': {'protectionAlg': {}}}
        ) as build,
        patch.object(CmpMessageResponder, '_get_encoded_protected_part', return_value=b'protected-part'),
        patch.object(GenericSigner, 'sign', return_value=b'signature') as sign,
        patch(
            'request.message_responder.cmp.x509.SubjectKeyIdentifier.from_public_key', return_value=Mock(digest=b'ski')
        ),
        patch('request.message_responder.cmp.encoder.encode', return_value=b'pkiconf'),
    ):
        CmpCertConfAuthentication().authenticate(context)
        CmpPkiConfResponder.build_response(context)
    assert build.call_args.kwargs['issuer_cert'] is signer.get_certificate.return_value
    sign.assert_called_once_with(b'protected-part', signer)
    assert context.http_response_content == b'pkiconf'


@pytest.mark.parametrize('operation', ['certification', 'certconf'])
def test_certconf_skips_devowner_for_non_initialization(operation: str) -> None:
    """Renewals and application-certificate confirmations keep the issuing-CA signer."""
    issued = Mock(
        domain=Mock(unique_name='tenant-domain'),
        device=Mock(),
        issued_credential_type=IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
    )
    context = CmpCertConfRequestContext(
        operation=operation,
        cert_hash=b'confirmed-certificate-hash',
        domain_str='.aoki',
    )
    with (
        patch.object(CmpCertConfAuthentication, '_resolve_issued_credential_by_cert_hash', return_value=issued),
        patch.object(AokiServiceMixin, 'get_domain_based_owner_credential') as resolve_owner,
    ):
        CmpCertConfAuthentication().authenticate(context)
    resolve_owner.assert_not_called()
    assert context.owner_credential is None
    assert context.is_aoki is False


def test_certconf_skips_devowner_for_challenge_password_initialization() -> None:
    """A MAC-protected challenge initialization never names the DevOwnerID."""
    issued = Mock(
        domain=Mock(unique_name='tenant-domain'),
        device=Mock(),
        issued_credential_type=IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
    )
    context = CmpCertConfRequestContext(
        operation='initialization',
        cert_hash=b'confirmed-certificate-hash',
        cmp_shared_secret='one-time-challenge',
    )
    with (
        patch.object(CmpCertConfAuthentication, '_resolve_issued_credential_by_cert_hash', return_value=issued),
        patch.object(AokiServiceMixin, 'get_domain_based_owner_credential') as resolve_owner,
    ):
        CmpCertConfAuthentication().authenticate(context)
    resolve_owner.assert_not_called()
    assert context.owner_credential is None


@pytest.mark.parametrize(
    ('operation', 'protocol', 'credential_type', 'shared_secret', 'expects_owner'),
    [
        (
            'initialization',
            OnboardingProtocol.AOKI,
            IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
            None,
            True,
        ),
        (
            'certification',
            OnboardingProtocol.AOKI,
            IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
            None,
            False,
        ),
        (
            'initialization',
            OnboardingProtocol.AOKI,
            IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
            'secret',
            False,
        ),
        (
            'initialization',
            OnboardingProtocol.CMP_IDEVID,
            IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
            None,
            False,
        ),
        (
            'initialization',
            OnboardingProtocol.AOKI,
            IssuedCredentialModel.IssuedCredentialType.APPLICATION_CREDENTIAL,
            None,
            False,
        ),
    ],
)
def test_hardened_certconf_devowner_gate(
    operation: str,
    protocol: OnboardingProtocol,
    credential_type: IssuedCredentialModel.IssuedCredentialType,
    shared_secret: str | None,
    *,
    expects_owner: bool,
) -> None:
    """The hardened certConf signer gate is tied to AOKI initialization only."""
    owner = Mock()
    issued = Mock(issued_credential_type=credential_type)
    transaction = Mock(
        operation=operation,
        device=Mock(onboarding_config=Mock(onboarding_protocol=protocol)),
        final_certificate=Mock(),
        domain=Mock(),
        owner_credential=None,
        request_der=b'',
    )
    context = CmpCertConfRequestContext(cmp_shared_secret=shared_secret)
    with (
        patch('request.security_hardening.get_credential_for_certificate_model', return_value=issued),
        patch.object(AokiServiceMixin, 'get_domain_based_owner_credential', return_value=owner) as resolve_owner,
    ):
        _configure_aoki_pkiconf_signer(context, transaction)
    if expects_owner:
        resolve_owner.assert_called_once_with(transaction.domain)
        assert context.owner_credential is owner
        assert context.is_aoki is True
    else:
        resolve_owner.assert_not_called()
        assert context.owner_credential is None
        assert context.is_aoki is False
