# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Django forms for issuing CA configuration and management."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar, NoReturn, cast

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from django import forms
from django.core.exceptions import ValidationError
from django.db import models, transaction
from django.utils.translation import gettext_lazy as _
from trustpoint_core.serializer import (
    CertificateCollectionSerializer,
    CertificateSerializer,
    CredentialSerializer,
    PrivateKeySerializer,
)

from crypto.application.capabilities import get_active_backend_capability_report
from crypto.application.service import TrustpointCryptoBackend
from crypto.domain.errors import CryptoError
from crypto.domain.policies import KeyPolicy, SigningExecutionMode
from crypto.models import CryptoManagedKeyModel
from onboarding.authorization import PermittedProtocolsAuthorization
from onboarding.models import NoOnboardingConfigModel, NoOnboardingPkiProtocol
from pki.authorization import PkiSecurityAuthorization
from pki.forms.cmp_request import CmpRequestFormMixin
from pki.forms.credentials import (
    encode_credential_password,
    parse_certificate_chain_upload,
    parse_certificate_upload,
    parse_private_key_upload,
    read_pkcs12_upload,
)
from pki.forms.est_request import EstRequestFormMixin
from pki.models import CaModel
from pki.models.ca import MIN_CRL_CYCLE_INTERVAL_HOURS
from pki.models.certificate import CertificateModel
from pki.models.credential import CredentialModel
from pki.models.truststore import TruststoreModel
from pki.services import credential_upload as uploads
from pki.services.credential_upload import parse_pkcs12
from pki.services.external_csr import certificate_matches_credential
from pki.services.key_generation import (
    KEY_TYPE_CHOICES,
    generate_pending_credential,
    key_spec_for_key_type,
    supported_key_type_choices,
)
from pki.services.management_ca import SELF_SIGNED_CA_PREFIX, self_signed_ca_name
from pki.util.x509 import CertificateVerifier
from trustpoint.logger import LoggerMixin
from util.field import UniqueNameValidator, get_certificate_name
from util.validation import ValidationError as UtilValidationError
from util.validation import validate_remote_ca_connection

MAX_PKCS12_UPLOAD_BYTES = uploads.MAX_PKCS12_UPLOAD_BYTES

if TYPE_CHECKING:
    from crypto.domain.specs import KeySpec


def get_ca_type_from_config() -> CaModel.CaTypeChoice:
    """Return the local managed-CA type used for newly created Trustpoint-managed CAs.

    The enum name is legacy. In the new architecture we no longer derive backend
    placement from the CA type, so locally managed CAs use one stable local type
    until the model can be renamed in a later migration.
    """
    return CaModel.CaTypeChoice.LOCAL_PKCS11


class IssuingCaImportMixin:
    """Mixin for Issuing CA import forms providing common validation and creation logic."""

    ca_role: CaModel.CaRole

    def __init__(self, *args: Any, ca_role: CaModel.CaRole = CaModel.CaRole.ISSUING, **kwargs: Any) -> None:
        """Remember the role selected before the add wizard started."""
        self.ca_role = ca_role
        super().__init__(*args, **kwargs)

    def _raise_validation_error(self, message: str) -> NoReturn:
        """Helper method to raise a ValidationError with a given message.

        Args:
            message (str): The error message to be included in the ValidationError.

        Raises:
            ValidationError: Always raised with the provided message.
        """
        raise ValidationError(str(message))

    def _validate_ca_certificate(self, cert_crypto: x509.Certificate) -> None:
        """Validate a CA certificate through the canonical model-level CA checks."""
        try:
            CaModel._validate_ca_certificate(cert_crypto)  # noqa: SLF001
        except ValidationError as exc:
            self._raise_validation_error('; '.join(str(message) for message in exc.messages))

    def _check_duplicate_issuing_ca(self, cert_crypto: x509.Certificate) -> None:
        """Checks if the certificate is already used by an existing Issuing CA."""
        certificate_in_db = CertificateModel.get_cert_by_sha256_fingerprint(
            cert_crypto.fingerprint(algorithm=hashes.SHA256()).hex()
        )
        if certificate_in_db:
            issuing_ca_qs = CaModel.objects.filter(credential__certificate=certificate_in_db)
            if issuing_ca_qs.exists():
                ca_in_db = issuing_ca_qs[0]
                err_msg = (
                    f'Issuing CA {ca_in_db.unique_name} is already configured with the same Issuing CA certificate.'
                )
                self._raise_validation_error(err_msg)

    def _verify_ca_cert_with_chain(
        self,
        cert: x509.Certificate,
        chain: list[x509.Certificate],
    ) -> None:
        """Verifies the CA certificate using the provided chain.

        The chain certificates are treated as untrusted intermediates used to
        build the path. The last certificate in the chain (or the cert itself if
        the chain is empty) is used as the trust anchor.

        If no chain is provided, the certificate is verified as self-signed.

        Args:
            cert: The CA certificate to verify.
            chain: Optional list of intermediate/root certificates for chain building.

        Raises:
            ValidationError: If certificate verification fails.
        """
        if not chain:
            try:
                cert.verify_directly_issued_by(cert)
            except (ValueError, TypeError) as e:
                self._raise_validation_error(f'CA certificate verification failed: {e}')
            return

        try:
            # Use the last cert in the chain as the trust anchor (root).
            trusted_roots = [chain[-1]]
            untrusted_intermediates = chain[:-1]

            CertificateVerifier.verify_ca_cert(
                cert=cert,
                trusted_roots=trusted_roots,
                untrusted_intermediates=untrusted_intermediates,
            )
        except ValueError as e:
            self._raise_validation_error(f'CA certificate verification failed: {e}')

    def _create_keyless_parent_hierarchy(
        self,
        cert: x509.Certificate,
        chain: list[x509.Certificate],
    ) -> CaModel | None:
        """Create keyless CA models for the imported certificate's issuer chain."""
        if not chain:
            return None

        from pki.forms.truststores import _create_or_get_keyless_ca, _sort_certificate_chain  # noqa: PLC0415

        sorted_certs = _sort_certificate_chain([cert, *chain])
        if not sorted_certs or sorted_certs[0] != cert:
            return None

        ca_by_subject: dict[bytes, CaModel] = {}
        parent_ca = None
        for chain_cert in reversed(sorted_certs[1:]):
            ca = _create_or_get_keyless_ca(chain_cert, parent_ca)
            ca_by_subject[chain_cert.subject.public_bytes()] = ca
            parent_ca = ca

        return ca_by_subject.get(cert.issuer.public_bytes())

    def _prepare_ca_import(
        self,
        cleaned_data: dict[str, Any],
        credential: CredentialSerializer,
        cert: x509.Certificate,
    ) -> None:
        unique_name = cleaned_data.get('unique_name') or get_certificate_name(cert)
        if CaModel.objects.filter(unique_name=unique_name).exists():
            self._raise_validation_error('Unique name is already taken. Choose another one.')
        chain = list(credential.additional_certificates or [])
        self._verify_ca_cert_with_chain(cert, chain)
        cleaned_data.update(unique_name=unique_name, credential_serializer=credential)

    @transaction.atomic
    def _finalize_issuing_ca_creation(
        self,
        unique_name: str | None,
        cert: x509.Certificate,
        credential_serializer: CredentialSerializer,
        chain: list[x509.Certificate] | None = None,
    ) -> CaModel:
        """Finalizes the creation of an imported Issuing CA after validation."""
        if not unique_name:
            unique_name = get_certificate_name(cert)

        if CaModel.objects.filter(unique_name=unique_name).exists():
            self._raise_validation_error('Unique name is already taken. Choose another one.')

        self._verify_ca_cert_with_chain(cert, chain or [])

        try:
            issuing_ca = self._create_protected_import_issuing_ca(
                unique_name=unique_name,
                cert=cert,
                credential_serializer=credential_serializer,
                chain=chain or [],
            )
        except CryptoError as exception:
            self._raise_validation_error(str(exception))
        except ValidationError:
            raise
        except Exception:  # noqa: BLE001
            self._raise_validation_error('Failed to process the Issuing CA. Please see logs for further details.')

        no_onboarding_config = NoOnboardingConfigModel()
        no_onboarding_config.set_pki_protocols([NoOnboardingPkiProtocol.MANUAL])
        no_onboarding_config.save()

        issuing_ca.no_onboarding_config = no_onboarding_config
        PermittedProtocolsAuthorization().check(issuing_ca)
        PkiSecurityAuthorization().check(issuing_ca)
        issuing_ca.save(update_fields=['no_onboarding_config'])

        return issuing_ca

    @transaction.atomic
    def _create_protected_import_issuing_ca(
        self,
        *,
        unique_name: str | None,
        cert: x509.Certificate,
        credential_serializer: CredentialSerializer,
        chain: list[x509.Certificate],
        backend_class: type[TrustpointCryptoBackend] | None = None,
    ) -> CaModel:
        """Create an issuing CA whose imported key is managed by the crypto backend."""
        ca_type = get_ca_type_from_config()
        CaModel._validate_ca_certificate(cert)  # noqa: SLF001
        CaModel._validate_ca_type(ca_type)  # noqa: SLF001

        if unique_name is None:
            unique_name = CaModel._generate_unique_name(cert)  # noqa: SLF001

        private_key = credential_serializer.private_key
        if private_key is None:
            self._raise_validation_error('Private key is missing from credential serializer.')
        if not isinstance(private_key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
            self._raise_validation_error('Only RSA and elliptic-curve CA private keys can be imported.')

        backend_impl = (backend_class or TrustpointCryptoBackend)()
        key_ref = backend_impl.import_managed_private_key(
            alias=unique_name,
            private_key=private_key,
            policy=KeyPolicy.managed_signing_key(
                signing_execution_mode=SigningExecutionMode.ALLOW_APPLICATION_HASH,
            ),
        )
        managed_key = CryptoManagedKeyModel.objects.get(pk=key_ref.id)
        credential_model = CredentialModel.save_managed_key_credential(
            certificate=cert,
            certificate_chain=chain,
            credential_type=CredentialModel.CredentialTypeChoice.ISSUING_CA,
            managed_key=managed_key,
        )
        parent_ca = self._create_keyless_parent_hierarchy(cert, chain)

        issuing_ca = CaModel(
            unique_name=unique_name,
            credential=credential_model,
            ca_type=ca_type,
            ca_role=self.ca_role,
            parent_ca=parent_ca,
        )
        issuing_ca.save()

        truststore = CaModel._create_chain_truststore(issuing_ca)  # noqa: SLF001
        issuing_ca.chain_truststore = truststore
        issuing_ca.save(update_fields=['chain_truststore'])
        return issuing_ca

    def _validate_credential_components(
        self, credential_serializer: CredentialSerializer
    ) -> tuple[x509.Certificate, Any]:
        """Validates the private key and certificate from the credential serializer."""
        pk = credential_serializer.private_key
        cert = credential_serializer.certificate

        if cert is None:
            self._raise_validation_error('Certificate is missing from credential serializer.')
        if pk is None:
            self._raise_validation_error('Private key is missing from credential serializer.')

        if pk.public_key() != cert.public_key():
            self._raise_validation_error('The provided private key does not match the Issuing CA certificate.')

        return cert, pk

    def _prepare_credential_serializer(
        self, credential_serializer: CredentialSerializer, _unique_name: str | None, _pk: Any
    ) -> None:
        """Validate the serializer before the key is imported through the crypto backend."""
        if credential_serializer.private_key is None:
            self._raise_validation_error('Private key is missing from credential serializer.')


class CaAddRoleSelectForm(forms.Form):
    """Choose whether the new CA serves endpoints or Trustpoint management certificates."""

    ca_role = forms.TypedChoiceField(
        choices=CaModel.CaRole.choices,
        coerce=int,
        initial=CaModel.CaRole.ISSUING,
        widget=forms.HiddenInput,
    )


class IssuingCaAddMethodSelectForm(forms.Form):
    """Form for selecting the method to add an Issuing Certificate Authority (CA).

    This form provides options to choose the method for adding a new Issuing CA.
    Users can select between importing from a file, generating a key pair and
    requesting an Issuing CA certificate, or configuring a remote Issuing CA.

    Attributes:
        method_select (ChoiceField): A dropdown to select the method for adding an Issuing CA.
            - `local_file_import`: Import a new Issuing CA from a file.
            - `local_request`: Generate a key-pair and request a certificate.
            - `remote_est`: Configure a remote Issuing CA.
    """

    method_select = forms.ChoiceField(
        label=_('Select Method'),
        choices=[
            ('local_file_import', _('Import a new Issuing CA from file')),
            ('local_request', _('Generate a key-pair and request an Issuing CA certificate')),
            ('remote_est', _('Configure a remote Issuing CA')),
            ('remote_csr', _('External PKI (CSR)')),
        ],
        initial='local_file_import',
        required=True,
    )


class IssuingCaAddAutoGenForm(forms.Form):
    """Form for generating the local auto-generated PKI."""

    has_supported_key_types: bool

    key_type = forms.ChoiceField(
        label=_('Key Type'),
        choices=KEY_TYPE_CHOICES,
        initial='RSA-2048',
        required=True,
        widget=forms.Select(attrs={'class': 'form-select'}),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Use only key types supported by the active crypto backend."""
        super().__init__(*args, **kwargs)
        choices = supported_key_type_choices()
        self.has_supported_key_types = bool(choices)
        key_type_field = cast('forms.ChoiceField', self.fields['key_type'])
        key_type_field.choices = choices or [('', _('No supported backend algorithms available'))]
        if not choices:
            key_type_field.widget.attrs['disabled'] = 'disabled'

    def clean_key_type(self) -> str:
        """Reject key types that the active backend cannot generate."""
        key_type = cast('str', self.cleaned_data['key_type'])
        supported_types = {value for value, _label in supported_key_type_choices()}
        if key_type not in supported_types:
            raise ValidationError(_('The active crypto backend does not support this key type.'))
        return key_type


class SelfSignedCaForm(IssuingCaAddAutoGenForm):
    """Create a self-signed CA with a chosen name and key algorithm."""

    unique_name = forms.CharField(
        label=_('Unique Name'),
        max_length=64,
        required=True,
        validators=[UniqueNameValidator()],
        initial=SELF_SIGNED_CA_PREFIX,
        help_text=_(
            'The SelfSignedCA_ prefix is required and added automatically if omitted. '
            'The full name is also used as the certificate common name and must not exceed 64 UTF-8 bytes.'
        ),
    )

    def clean_unique_name(self) -> str:
        """Reject names already used by a CA or a managed key."""
        unique_name = self_signed_ca_name(cast('str', self.cleaned_data['unique_name']))
        if CaModel.objects.filter(unique_name=unique_name).exists():
            raise ValidationError(_('A CA with this unique name already exists.'))
        if CryptoManagedKeyModel.objects.filter(alias=unique_name).exists():
            raise ValidationError(_('A cryptographic key with this name already exists.'))
        return unique_name


class IssuingCaFileTypeSelectForm(forms.Form):
    """Form for selecting the file type when importing an Issuing CA.

    This form allows users to choose the type of file to use for importing an
    Issuing Certificate Authority (CA). Supported formats include PKCS#12 and
    other common certificate formats such as PEM, PKCS#1, PKCS#7, and PKCS#8.

    Attributes:
        method_select (ChoiceField): A dropdown to select the file type for the Issuing CA.
    """

    # TODO(AlexHx8472): do we need .jks? Java Keystore  # noqa: FIX002
    method_select = forms.ChoiceField(
        label=_('File Type'),
        choices=[
            ('pkcs_12', _('PKCS#12')),
            ('other', _('PEM, PKCS#1, PKCS#7, PKCS#8')),
        ],
        initial='pkcs_12',
        required=True,
    )


class IssuingCaAddFileImportPkcs12Form(IssuingCaImportMixin, LoggerMixin, forms.Form):
    """Form for importing an Issuing CA using a PKCS#12 file.

    This form allows the user to upload a PKCS#12 file containing the private key
    and certificate chain, along with an optional password. It validates the
    uploaded file and its contents and ensures the unique name is not already
    used by another Issuing CA.

    Attributes:
        unique_name (CharField): A unique name for the Issuing CA.
        pkcs12_file (FileField): The PKCS#12 file containing the private key and certificates.
        pkcs12_password (CharField): An optional password for the PKCS#12 file.
    """

    unique_name = forms.CharField(
        max_length=256,
        label=_('[Optional] Unique Name'),
        widget=forms.TextInput(attrs={'autocomplete': 'nope'}),
        required=False,
        validators=[UniqueNameValidator()],
    )

    pkcs12_file = forms.FileField(label=_('PKCS#12 File (.p12, .pfx)'), required=True)
    pkcs12_password = forms.CharField(
        # hack, force autocomplete off in chrome with: one-time-code  # noqa: FIX004
        widget=forms.PasswordInput(attrs={'autocomplete': 'one-time-code'}),
        label=_('[Optional] PKCS#12 password'),
        required=False,
    )

    def _read_and_encode_pkcs12_file(self, cleaned_data: dict[str, Any]) -> tuple[bytes, bytes | None]:
        """Read bounded PKCS#12 data and encode its optional password."""
        raw = read_pkcs12_upload(cleaned_data.get('pkcs12_file'))
        return raw, encode_credential_password(cleaned_data.get('pkcs12_password'), pkcs12=True)

    def _parse_and_prepare_credential(
        self, pkcs12_raw: bytes, pkcs12_password: bytes | None, _unique_name: str | None
    ) -> CredentialSerializer:
        """Parses the PKCS#12 file and prepares the credential serializer."""
        try:
            credential_serializer = parse_pkcs12(pkcs12_raw, pkcs12_password)
            if credential_serializer.private_key is None:
                self._raise_validation_error('Private key is missing from credential serializer.')
        except ValidationError:
            raise
        except Exception as exception:
            err_msg = _('Failed to parse and load the uploaded file. Either wrong password or corrupted file.')
            raise ValidationError(err_msg) from exception

        return credential_serializer

    def _validate_ca_certificate_from_serializer(self, credential_serializer: CredentialSerializer) -> x509.Certificate:
        """Validates that the certificate is a CA certificate."""
        cert_crypto = credential_serializer.certificate
        if cert_crypto is None:
            self._raise_validation_error('Certificate is missing from credential serializer.')
        self._validate_ca_certificate(cert_crypto)
        self._check_duplicate_issuing_ca(cert_crypto)
        return cert_crypto

    def clean(self) -> None:
        """Cleans and validates the entire form.

        This method performs additional validation on the cleaned data to ensure
        all required fields are valid and consistent. It checks the uploaded PKCS#12
        file and its password (if provided) and validates that the unique name
        does not conflict with existing entries. Any issues during validation
        raise appropriate errors.

        Raises:
            ValidationError: If the data is invalid, such as when the unique name
            is already taken or the PKCS#12 file cannot be read or parsed.
        """
        cleaned_data = super().clean()
        if self.errors:
            return
        if not cleaned_data:  # only for typing, cleaned_data should always be a dict, but not entirely sure
            exc_msg = 'No data was provided.'
            raise ValidationError(exc_msg)
        unique_name = cleaned_data.get('unique_name')

        pkcs12_raw, pkcs12_password = self._read_and_encode_pkcs12_file(cleaned_data)
        credential_serializer = self._parse_and_prepare_credential(pkcs12_raw, pkcs12_password, unique_name)
        cert_crypto, private_key = self._validate_credential_components(credential_serializer)
        self._prepare_credential_serializer(credential_serializer, unique_name, private_key)
        self._validate_ca_certificate_from_serializer(credential_serializer)

        self._prepare_ca_import(cleaned_data, credential_serializer, cert_crypto)

    def save(self) -> CaModel:
        """Persist the validated CA and its protected key."""
        credential: CredentialSerializer = self.cleaned_data['credential_serializer']
        cert = credential.certificate
        if cert is None:
            self._raise_validation_error('Certificate is missing from credential serializer.')
        return self._finalize_issuing_ca_creation(
            self.cleaned_data['unique_name'],
            cert,
            credential,
            list(credential.additional_certificates or []),
        )


class IssuingCaAddFileImportSeparateFilesForm(IssuingCaImportMixin, LoggerMixin, forms.Form):
    """Form for importing an Issuing CA using separate files.

    This form allows the user to upload a private key file, its password (optional),
    an Issuing CA certificate file, and an optional certificate chain. The form
    validates the uploaded files, ensuring they are correctly formatted, within
    size limits, and not already associated with an existing Issuing CA.

    Attributes:
        unique_name (CharField): A unique name for the Issuing CA.
        private_key_file (FileField): The private key file (.key, .pem).
        private_key_file_password (CharField): An optional password for the private key.
        ca_certificate (FileField): The Issuing CA certificate file (.cer, .der, .pem, .p7b, .p7c).
        ca_certificate_chain (FileField): An optional certificate chain file.
    """

    unique_name = forms.CharField(
        max_length=256,
        label=_('[Optional] Unique Name'),
        widget=forms.TextInput(attrs={'autocomplete': 'nope'}),
        required=False,
        validators=[UniqueNameValidator()],
    )
    ca_certificate = forms.FileField(label=_('Issuing CA Certificate (.cer, .der, .pem, .p7b, .p7c)'), required=True)
    ca_certificate_chain = forms.FileField(label=_('[Optional] Certificate Chain (.pem, .p7b, .p7c).'), required=False)
    private_key_file = forms.FileField(label=_('Private Key File (.key, .pem)'), required=True)
    private_key_file_password = forms.CharField(
        # hack, force autocomplete off in chrome with: one-time-code  # noqa: FIX004
        widget=forms.PasswordInput(attrs={'autocomplete': 'one-time-code'}),
        label=_('[Optional] Private Key File Password'),
        required=False,
    )

    def clean_private_key_file(self) -> PrivateKeySerializer:
        """Validate and parse the uploaded private key file."""
        return parse_private_key_upload(
            self.cleaned_data.get('private_key_file'), self.data.get('private_key_file_password') or None
        )

    def clean_ca_certificate(self) -> CertificateSerializer:
        """Validates and parses the uploaded Issuing CA certificate file.

        This method ensures the provided Issuing CA certificate file is valid and
        not already associated with an existing Issuing CA in the database. If the
        file is too large, corrupted, or already in use, a validation error is raised.

        Returns:
            CertificateSerializer: A serializer containing the parsed certificate.

        Raises:
            ValidationError: If the file is missing, too large, corrupted, or already
            associated with an existing Issuing CA.
        """
        certificate_serializer = parse_certificate_upload(
            self.cleaned_data.get('ca_certificate'),
            missing_message='No Issuing CA file was uploaded.',
            too_large_message='Issuing CA file is too large, max. 64 kiB.',
            parse_message='Failed to parse the Issuing CA certificate. Seems to be corrupted.',
        )

        cert_crypto = certificate_serializer.as_crypto()
        if cert_crypto.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False:
            err_msg = 'The provided certificate is not a CA certificate.'
            self._raise_validation_error(err_msg)

        self._validate_ca_certificate(cert_crypto)
        self._check_duplicate_issuing_ca(cert_crypto)

        return certificate_serializer

    def clean_ca_certificate_chain(self) -> CertificateCollectionSerializer | None:
        """Parse an optional certificate chain using shared upload limits."""
        return parse_certificate_chain_upload(
            self.cleaned_data.get('ca_certificate_chain'),
            parse_message=_('Failed to parse the Issuing CA certificate chain. Seems to be corrupted.'),
        )

    def clean(self) -> None:
        """Cleans and validates the form data.

        This method performs additional validation on the provided data,
        such as ensuring the unique name, private key file, and certificates
        are valid. It also initializes and saves the issuing CA configuration
        if all checks pass.

        Raises:
            ValidationError: If the form data is invalid or there is an error during processing.
        """
        cleaned_data = super().clean()
        if self.errors:
            return
        if not cleaned_data:
            return

        unique_name = cleaned_data.get('unique_name')
        private_key_serializer = cleaned_data.get('private_key_file')
        ca_certificate_serializer = cleaned_data.get('ca_certificate')
        ca_certificate_chain_serializer = cleaned_data.get('ca_certificate_chain') or None

        if not private_key_serializer or not ca_certificate_serializer:
            return

        credential_serializer = CredentialSerializer.from_serializers(
            private_key_serializer=private_key_serializer,
            certificate_serializer=ca_certificate_serializer,
            certificate_collection_serializer=ca_certificate_chain_serializer,
        )

        cert, pk = self._validate_credential_components(credential_serializer)
        self._prepare_credential_serializer(credential_serializer, unique_name, pk)

        self._prepare_ca_import(cleaned_data, credential_serializer, cert)

    def save(self) -> CaModel:
        """Persist the validated CA and its protected key."""
        credential: CredentialSerializer = self.cleaned_data['credential_serializer']
        cert = credential.certificate
        if cert is None:
            self._raise_validation_error('Certificate is missing from credential serializer.')
        return self._finalize_issuing_ca_creation(
            self.cleaned_data['unique_name'],
            cert,
            credential,
            list(credential.additional_certificates or []),
        )


class IssuingCaAddRequestMixin(LoggerMixin, forms.ModelForm[CaModel]):
    """Mixin for forms requesting an Issuing CA certificate from remote servers."""

    KEY_TYPE_CHOICES: ClassVar[list[tuple[str, str]]] = KEY_TYPE_CHOICES
    ca_role: CaModel.CaRole

    class Meta:
        """Meta class for IssuingCaAddRequestMixin."""

        model = CaModel
        fields: ClassVar[list[str]] = [
            'unique_name',
            'remote_host',
            'remote_port',
            'remote_path',
            'est_username',
            'ca_type',
        ]

    key_type = forms.ChoiceField(
        label=_('Key Type'),
        choices=KEY_TYPE_CHOICES,
        initial='RSA-2048',
        required=True,
        help_text=_('Select the cryptographic key type and parameters. It must match the issuing CA key type.'),
    )

    def __init__(
        self,
        *args: Any,
        ca_role: CaModel.CaRole = CaModel.CaRole.ISSUING,
        **kwargs: Any,
    ) -> None:
        """Initialize backend-capability-aware key choices and the selected CA role."""
        self.ca_role = ca_role
        super().__init__(*args, **kwargs)
        supported_choices = self._supported_key_type_choices()
        key_type_field = cast('forms.ChoiceField', self.fields['key_type'])
        if supported_choices:
            key_type_field.choices = supported_choices
            if key_type_field.initial not in {choice[0] for choice in supported_choices}:
                key_type_field.initial = supported_choices[0][0]
        else:
            key_type_field.choices = [('', _('No supported backend algorithms available'))]
            key_type_field.widget.attrs['disabled'] = 'disabled'

    @classmethod
    def _key_spec_for_key_type(cls, key_type: str) -> KeySpec:
        """Map the form key type to a backend key spec."""
        return key_spec_for_key_type(key_type)

    @classmethod
    def _supported_key_type_choices(cls) -> list[tuple[str, str]]:
        """Return key type choices supported by the active backend."""
        return supported_key_type_choices(cls.KEY_TYPE_CHOICES, report=get_active_backend_capability_report())

    def clean(self) -> dict[str, Any]:
        """Validate the form data."""
        cleaned_data = cast('dict[str, Any]', super().clean())
        remote_host = cleaned_data.get('remote_host')
        remote_port = cleaned_data.get('remote_port')
        remote_path = cleaned_data.get('remote_path')
        key_type = cleaned_data.get('key_type')

        supported_key_types = {value for value, _label in self._supported_key_type_choices()}
        if not supported_key_types:
            self.add_error('key_type', _('The active crypto backend cannot generate any supported issuing-CA key.'))
        elif key_type not in supported_key_types:
            self.add_error('key_type', _('The active crypto backend does not support this issuing-CA key type.'))

        if remote_host and remote_path:
            try:
                validate_remote_ca_connection(remote_host, remote_port, remote_path)
            except UtilValidationError as e:
                msg = f'Remote CA connection validation failed: {e}'
                raise forms.ValidationError(msg) from e

        unique_name = cleaned_data.get('unique_name')
        if unique_name and CryptoManagedKeyModel.objects.filter(alias=unique_name).exists():
            self.add_error('unique_name', _('A cryptographic key with this name already exists.'))

        return cleaned_data

    def _create_credential(self, *, alias: str | None = None) -> CredentialModel:
        """Create and return a temporary credential for the CA."""
        return generate_pending_credential(
            alias=alias or self.cleaned_data['unique_name'],
            key_type=self.cleaned_data['key_type'],
            credential_type=CredentialModel.CredentialTypeChoice.ISSUING_CA,
            backend=TrustpointCryptoBackend(),
            policy=KeyPolicy.managed_signing_key(
                signing_execution_mode=SigningExecutionMode.ALLOW_APPLICATION_HASH,
            ),
        )

    def save(self, *, commit: bool = True) -> CaModel:  # type: ignore[override]
        """Save the form and create the CA model with configuration.

        Credential/managed-key creation is intentionally not performed here; it is
        the responsibility of subclasses, which decide whether and when a managed
        key is required (e.g. not for RA-mode configurations).
        """
        instance = super().save(commit=False)
        instance.ca_role = self.ca_role

        if commit:
            instance.save()
        return instance


class IssuingCaAddRequestEstForm(IssuingCaAddRequestMixin):
    """Form for requesting an Issuing CA certificate using EST."""

    class Meta:
        """Meta class for IssuingCaAddRequestEstForm."""

        model = CaModel
        fields: ClassVar[list[str]] = [
            'unique_name',
            'remote_host',
            'remote_port',
            'remote_path',
            'est_username',
            'est_password',
            'ca_type',
        ]

    est_username = forms.CharField(
        label=_('EST Username'),
        max_length=128,
        required=True,
        help_text=_('Username for EST authentication'),
    )

    est_password = forms.CharField(
        label=_('EST Password'),
        widget=forms.PasswordInput,
        required=True,
        help_text=_('Password for EST authentication'),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the form."""
        super().__init__(*args, **kwargs)
        self.fields['remote_port'].initial = 443
        self.fields['remote_path'].initial = '/.well-known/est/simpleenroll'
        self.fields['ca_type'].initial = CaModel.CaTypeChoice.REMOTE_ISSUING_EST
        self.fields['ca_type'].widget = forms.HiddenInput()

    def save(self, *, is_ra_mode: bool = False) -> CaModel:  # type: ignore[override]
        """Save the form and create the CA model with configuration.

        If is_ra_mode is True, create a REMOTE_EST_RA (Registration Authority) instead of REMOTE_ISSUING_EST.
        """
        with transaction.atomic():
            instance = super().save(commit=False)
            if is_ra_mode:
                instance.ca_type = CaModel.CaTypeChoice.REMOTE_EST_RA
                instance.credential = None
                instance.certificate = None  # Will be set from truststore later
            else:
                instance.ca_type = CaModel.CaTypeChoice.REMOTE_ISSUING_EST
                instance.credential = self._create_credential()

            no_onboarding_config = NoOnboardingConfigModel.objects.create(
                pki_protocols=NoOnboardingPkiProtocol.EST_USERNAME_PASSWORD,
                est_password=self.cleaned_data['est_password'],
                trust_store=None,  # Will be set later via truststore association
            )
            instance.no_onboarding_config = no_onboarding_config
            instance.est_username = self.cleaned_data['est_username']

            PermittedProtocolsAuthorization().check(instance)
            PkiSecurityAuthorization().check(instance)

            instance.save()
        return instance


class CaRoleFormMixin(forms.Form):
    """Carry the CA role chosen before the add wizard through to finalization."""

    ca_role = forms.TypedChoiceField(
        choices=CaModel.CaRole.choices,
        coerce=int,
        initial=CaModel.CaRole.ISSUING,
        widget=forms.HiddenInput,
    )


class IssuingCaRequestEstForm(CaRoleFormMixin, EstRequestFormMixin, forms.Form):
    """Request an Issuing CA certificate from an external EST PKI (session-based wizard)."""

    key_type_choices = KEY_TYPE_CHOICES
    key_type_initial = 'RSA-2048'
    remote_port_initial = 443
    est_authentication_required = True

    unique_name = forms.CharField(
        label=_('Unique Name'),
        max_length=100,
        required=True,
        validators=[UniqueNameValidator()],
        help_text=_('A unique name for the new Issuing CA.'),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Apply the Issuing CA defaults to the shared EST request fields."""
        super().__init__(*args, **kwargs)
        self._apply_est_request_defaults()


class IssuingCaRequestCmpForm(CaRoleFormMixin, CmpRequestFormMixin, forms.Form):
    """Request an Issuing CA certificate from an external CMP PKI (session-based wizard)."""

    key_type_choices = KEY_TYPE_CHOICES
    key_type_initial = 'RSA-2048'
    remote_port_initial = 443

    unique_name = forms.CharField(
        label=_('Unique Name'),
        max_length=100,
        required=True,
        validators=[UniqueNameValidator()],
        help_text=_('A unique name for the new Issuing CA.'),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Apply the Issuing CA defaults to the shared CMP request fields."""
        super().__init__(*args, **kwargs)
        self._apply_cmp_request_defaults()


class IssuingCaAddRequestExternalCsrForm(IssuingCaAddRequestMixin):
    """Form for generating a CSR for an external PKI issuance flow."""

    class Meta:
        """Meta class for IssuingCaAddRequestExternalCsrForm."""

        model = CaModel
        fields: ClassVar[list[str]] = ['unique_name', 'ca_type']

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the form."""
        super().__init__(*args, **kwargs)
        self.fields['ca_type'].initial = CaModel.CaTypeChoice.REMOTE_ISSUING_CSR
        self.fields['ca_type'].widget = forms.HiddenInput()

    def save(self, *, commit: bool = True) -> CaModel:  # type: ignore[override]
        """Save the CSR-based external-PKI CA configuration."""
        instance = super().save(commit=False)
        instance.ca_type = CaModel.CaTypeChoice.REMOTE_ISSUING_CSR
        instance.credential = self._create_credential()

        no_onboarding_config = NoOnboardingConfigModel()
        no_onboarding_config.set_pki_protocols([NoOnboardingPkiProtocol.MANUAL])
        no_onboarding_config.save()
        instance.no_onboarding_config = no_onboarding_config

        PermittedProtocolsAuthorization().check(instance)
        PkiSecurityAuthorization().check(instance)

        if commit:
            instance.save()
        return instance


class IssuingCaExternalCsrCertificateForm(forms.Form):
    """Form for uploading the certificate issued for an external CSR."""

    certificate = forms.FileField(
        label=_('Issued Issuing CA Certificate (.cer, .der, .pem)'),
        required=True,
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the form with the pending issuing CA."""
        self.instance: CaModel = kwargs.pop('instance')
        super().__init__(*args, **kwargs)

    def clean_certificate(self) -> CertificateSerializer:
        """Parse and validate the externally issued CA certificate."""
        certificate_serializer = parse_certificate_upload(
            self.cleaned_data.get('certificate'),
            missing_message='No Issuing CA file was uploaded.',
            too_large_message=_('Certificate file is too large, max. 64 kiB.'),
            parse_message=_('Failed to parse the Issuing CA certificate.'),
        )
        try:
            certificate = certificate_serializer.as_crypto()
            basic_constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        except Exception as exception:
            raise forms.ValidationError(_('Failed to parse the Issuing CA certificate.')) from exception

        if not basic_constraints.ca:
            raise forms.ValidationError(_('The provided certificate is not a CA certificate.'))

        if self.instance.credential is None:
            raise forms.ValidationError(_('The Issuing CA credential is missing.'))

        if not certificate_matches_credential(certificate, self.instance.credential):
            raise forms.ValidationError(_('The uploaded certificate does not match the generated CSR.'))

        return certificate_serializer


class IssuingCaAddRequestCmpForm(IssuingCaAddRequestMixin):
    """Generic form for configuring a remote CMP endpoint (CA or RA).

    This form is used for both requesting an Issuing CA certificate via CMP and
    for setting up a remote CMP RA (Registration Authority) configuration.

    Fields include remote host, port, path, and the shared secret for CMP
    authentication. The form can be extended or reused for both CA and RA
    scenarios.
    """

    class Meta:
        """Meta class for IssuingCaAddRequestCmpForm."""

        model = CaModel
        fields: ClassVar[list[str]] = [
            'unique_name',
            'remote_host',
            'remote_port',
            'remote_path',
            'ca_type',
            'cmp_sender_kid',
        ]

    cmp_shared_secret = forms.CharField(
        label=_('CMP Shared Secret'),
        widget=forms.PasswordInput,
        required=True,
        help_text=_('Shared secret for CMP authentication'),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the form."""
        super().__init__(*args, **kwargs)
        self.fields['remote_port'].initial = 443
        self.fields['remote_path'].initial = '/.well-known/cmp/p/certification'
        self.fields['ca_type'].initial = CaModel.CaTypeChoice.REMOTE_ISSUING_CMP
        self.fields['ca_type'].widget = forms.HiddenInput()

    def save(self, *, is_ra_mode: bool = False) -> CaModel:  # type: ignore[override]
        """Save the form and create the CA model with configuration.

        If is_ra_mode is True, create a REMOTE_CMP_RA (Registration Authority) instead of REMOTE_ISSUING_CMP.
        """
        with transaction.atomic():
            instance = super().save(commit=False)
            if is_ra_mode:
                instance.ca_type = CaModel.CaTypeChoice.REMOTE_CMP_RA
                instance.credential = None
                instance.certificate = None  # Will be set from truststore later
            else:
                instance.ca_type = CaModel.CaTypeChoice.REMOTE_ISSUING_CMP
                instance.credential = self._create_credential()

            no_onboarding_config = NoOnboardingConfigModel.objects.create(
                pki_protocols=NoOnboardingPkiProtocol.CMP_SHARED_SECRET,
                cmp_shared_secret=self.cleaned_data['cmp_shared_secret'],
                trust_store=None,  # Will be set later via truststore association
            )
            instance.no_onboarding_config = no_onboarding_config

            PermittedProtocolsAuthorization().check(instance)
            PkiSecurityAuthorization().check(instance)

            instance.save()
        return instance


class IssuingCaTruststoreAssociationForm(forms.Form):
    """Form for associating a truststore with an Issuing CA."""

    trust_store = forms.ModelChoiceField(
        queryset=TruststoreModel.objects.none(),  # Set in __init__
        empty_label='----------',
        required=True,
        label=_('Trust Store'),
        help_text=_('Select a trust store to associate with this Issuing CA'),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the form."""
        self.instance: CaModel = kwargs.pop('instance')
        super().__init__(*args, **kwargs)

        trust_store_field = cast('forms.ModelChoiceField[TruststoreModel]', self.fields['trust_store'])
        trust_store_field.queryset = TruststoreModel.objects.filter(intended_usage__in=self._allowed_usages())

        if self.instance.ca_type == CaModel.CaTypeChoice.REMOTE_EST_RA:
            trust_store_field.help_text = _(
                'Select an "Issuing CA Chain" trust store to establish the RA certificate, '
                'or a "TLS" trust store to validate the HTTPS connection. Both can be associated in any order.'
            )
        elif self.instance.ca_type in (
            CaModel.CaTypeChoice.REMOTE_ISSUING_CMP,
            CaModel.CaTypeChoice.REMOTE_ISSUING_CSR,
            CaModel.CaTypeChoice.REMOTE_CMP_RA,
        ):
            trust_store_field.help_text = _('Only "Issuing CA Chain" truststores can be associated.')
        else:
            trust_store_field.help_text = _(
                'EST: Import the TLS server certificate of the remote PKI (used for HTTPS connection security)'
            )

        if self.instance.no_onboarding_config and self.instance.no_onboarding_config.trust_store:
            trust_store_field.initial = self.instance.no_onboarding_config.trust_store

    def _allowed_usages(self) -> list[TruststoreModel.IntendedUsage]:
        """Return the truststore usages this CA accepts, independent of association order."""
        if self.instance.ca_type == CaModel.CaTypeChoice.REMOTE_EST_RA:
            return [TruststoreModel.IntendedUsage.ISSUING_CA_CHAIN, TruststoreModel.IntendedUsage.TLS]
        if self.instance.ca_type in (
            CaModel.CaTypeChoice.REMOTE_ISSUING_CMP,
            CaModel.CaTypeChoice.REMOTE_ISSUING_CSR,
            CaModel.CaTypeChoice.REMOTE_CMP_RA,
        ):
            return [TruststoreModel.IntendedUsage.ISSUING_CA_CHAIN]
        return [TruststoreModel.IntendedUsage.TLS]

    def save(self) -> None:
        """Save the truststore association to the CA's onboarding config."""
        ca = self.instance
        if not ca.no_onboarding_config:
            err_msg = _('Expected CaModel that has a no_onboarding_config.')
            raise forms.ValidationError(err_msg)

        store = self.cleaned_data['trust_store']
        is_chain = store.intended_usage == TruststoreModel.IntendedUsage.ISSUING_CA_CHAIN
        if is_chain and ca.ca_type in (CaModel.CaTypeChoice.REMOTE_EST_RA, CaModel.CaTypeChoice.REMOTE_CMP_RA):
            self._associate_chain(store)

        # An EST RA uses the onboarding trust store for HTTPS, so a CA chain must not overwrite it.
        if not (is_chain and ca.ca_type == CaModel.CaTypeChoice.REMOTE_EST_RA):
            ca.no_onboarding_config.trust_store = store
            ca.no_onboarding_config.full_clean()
            ca.no_onboarding_config.save()

    def _associate_chain(self, store: TruststoreModel) -> None:
        """Derive the RA certificate and parent from the chain instead of trusting upload order."""
        from pki.forms.truststores import _sort_certificate_chain  # noqa: PLC0415

        certificates = [
            order.certificate.get_certificate_serializer().as_crypto()
            for order in store.truststoreordermodel_set.order_by('order')
        ]
        sorted_certs = _sort_certificate_chain(certificates)
        if not sorted_certs:
            raise forms.ValidationError(
                _('The selected trust store does not contain a single valid certificate chain.')
            )

        ra_certificate = sorted_certs[0]
        try:
            constraints = ra_certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound as exc:
            raise forms.ValidationError(_('The selected trust store does not contain a CA certificate.')) from exc
        if not constraints.ca:
            raise forms.ValidationError(_('The selected trust store does not contain a CA certificate.'))

        ra_fingerprint = ra_certificate.fingerprint(hashes.SHA256()).hex().upper()
        ra_cert_model = CertificateModel.objects.filter(sha256_fingerprint=ra_fingerprint).first()
        if ra_cert_model is None:
            raise forms.ValidationError(_('The selected trust store does not contain a known CA certificate.'))

        parent_ca = None
        if len(sorted_certs) > 1:
            parent_fingerprint = sorted_certs[1].fingerprint(hashes.SHA256()).hex().upper()
            parent_ca = CaModel.objects.filter(
                models.Q(certificate__sha256_fingerprint=parent_fingerprint)
                | models.Q(credential__certificate__sha256_fingerprint=parent_fingerprint)
            ).first()

        self.instance.chain_truststore = store
        self.instance.certificate = ra_cert_model
        self.instance.parent_ca = parent_ca
        self.instance.save(update_fields=['chain_truststore', 'certificate', 'parent_ca'])


class IssuingCaCrlCycleForm(forms.ModelForm[CaModel]):
    """Form for configuring CRL cycle settings for an Issuing CA."""

    class Meta:
        """Meta class for IssuingCaCrlCycleForm."""

        model = CaModel
        fields: ClassVar[list[str]] = [
            'crl_cycle_enabled',
            'crl_cycle_interval_hours',
            'crl_validity_hours',
            'auto_crl_on_revocation_enabled',
        ]

    crl_cycle_enabled = forms.BooleanField(
        label=_('Enable CRL Cycle Updates'),
        required=False,
        help_text=_('Enable automatic periodic CRL generation for this CA'),
    )

    crl_cycle_interval_hours = forms.FloatField(
        label=_('CRL Cycle Interval (hours)'),
        initial=24,
        help_text=_('The interval in hours between CRL generations (minimum 5 minutes)'),
        widget=forms.NumberInput(attrs={'class': 'form-control', 'step': 'any'}),
    )

    crl_validity_hours = forms.FloatField(
        label=_('CRL Validity (hours)'),
        initial=24,
        help_text=_('The validity period in hours for generated CRLs'),
        widget=forms.NumberInput(attrs={'class': 'form-control', 'step': 'any'}),
    )

    auto_crl_on_revocation_enabled = forms.BooleanField(
        label=_('Auto-Generate CRL on Revocation'),
        required=False,
        help_text=_('Automatically generate a new CRL when a certificate is revoked'),
    )

    def clean_crl_cycle_interval_hours(self) -> float:
        """Validate the CRL cycle interval."""
        interval = self.cleaned_data.get('crl_cycle_interval_hours')
        if interval is None:
            interval = 24
        interval_float = float(interval)
        if interval_float < MIN_CRL_CYCLE_INTERVAL_HOURS:
            raise ValidationError(_('CRL cycle interval must be at least 5 minutes'))
        return interval_float

    def clean(self) -> dict[str, Any]:
        """Validate that the CA is active."""
        cleaned_data = super().clean()
        if cleaned_data is None:
            cleaned_data = {}

        if self.instance and self.instance.pk and not self.instance.is_active:
            raise ValidationError(_('Cannot configure CRL settings: CA is deactivated.'))

        return cleaned_data

    def clean_crl_validity_hours(self) -> float:
        """Validate the CRL validity against the active security policy maximum."""
        validity = self.cleaned_data.get('crl_validity_hours')
        if validity is None:
            validity = 24.0
        validity_float = float(validity)

        from management.models import SecurityConfig  # noqa: PLC0415

        try:
            cfg = SecurityConfig.get_single()
        except SecurityConfig.DoesNotExist:
            return validity_float
        except SecurityConfig.MultipleObjectsReturned as exc:
            msg = _('Exactly one security policy is required to validate CRL settings.')
            raise ValidationError(msg) from exc

        max_days: int | None = cfg.max_crl_validity_days
        if max_days is not None:
            max_hours = float(max_days) * 24
            if validity_float > max_hours:
                raise ValidationError(
                    _(
                        'CRL validity of %(hours).2f hours (%(days).1f days) exceeds the maximum of '
                        '%(max_days)d days permitted by the active security policy.'
                    )
                    % {
                        'hours': validity_float,
                        'days': validity_float / 24,
                        'max_days': max_days,
                    }
                )
        return validity_float

    def save(self, *, commit: bool = True) -> CaModel:  # type: ignore[override]
        """Save the form and schedule the next CRL generation if enabled."""
        instance = super().save(commit=False)
        if not isinstance(instance, CaModel):
            msg = 'Expected CaModel instance'
            raise TypeError(msg)

        PkiSecurityAuthorization().check(instance)

        if commit:
            instance.save()
            if instance.crl_cycle_enabled:
                instance.schedule_next_crl_generation()
            else:
                instance.clear_crl_schedules()

        return instance
