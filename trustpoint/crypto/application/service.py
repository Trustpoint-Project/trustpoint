# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Application-facing crypto backend service."""

from __future__ import annotations

import secrets
from time import perf_counter
from typing import TYPE_CHECKING, cast

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import DatabaseError, transaction

from appsecrets.models import AppSecretBackendKind, AppSecretBackendModel
from appsecrets.service import get_app_secret_service
from crypto.adapters.pkcs11.bindings import Pkcs11ManagedKeyBinding
from crypto.adapters.protected_import.bindings import ProtectedImportManagedKeyBinding
from crypto.adapters.rest.bindings import RestManagedKeyBinding
from crypto.adapters.software.backend import SoftwareBackend
from crypto.adapters.software.bindings import SoftwareManagedKeyBinding
from crypto.application.audit import (
    audit_crypto_backend_operation,
    decrypt_request_audit_details,
    key_policy_audit_details,
    key_spec_audit_details,
    sign_request_audit_details,
)
from crypto.application.backend_factory import BackendAdapterFactory, DefaultBackendAdapterFactory
from crypto.application.capabilities import BackendCapabilityService
from crypto.application.protected_import import (
    ProtectedImportKeyOperations,
    SupportedImportedPrivateKey,
    encrypt_imported_private_key,
    imported_key_algorithm,
)
from crypto.domain.errors import (
    CryptoError,
    KeyNotFoundError,
    MechanismUnsupportedError,
    ProviderConfigurationError,
    ProviderOperationNotImplementedError,
    UnsupportedKeySpecError,
)
from crypto.domain.policies import KeyPolicy, KeyUsage, SigningExecutionMode
from crypto.domain.refs import ManagedKeyRef, ManagedKeyVerification, ManagedKeyVerificationStatus
from crypto.models import BackendKind, CryptoManagedKeyModel, CryptoProviderProfileModel, ManagedKeyStatus
from crypto.repositories import CryptoManagedKeyRepository, CryptoProviderProfileRepository, ManagedKeyBinding
from trustpoint.logger import LoggerMixin

if TYPE_CHECKING:
    from crypto.application.provider_backend import ManagedKeyBackendAdapter
    from crypto.domain.algorithms import SupportedPublicKey
    from crypto.domain.specs import DecryptRequest, KeySpec, SignRequest


class TrustpointCryptoBackend(LoggerMixin):
    """Stateless application-facing crypto service for the configured instance backend."""

    provider_name = 'trustpoint'

    def __init__(
        self,
        *,
        profile_repository: CryptoProviderProfileRepository | None = None,
        managed_key_repository: CryptoManagedKeyRepository | None = None,
        adapter_factory: BackendAdapterFactory | None = None,
    ) -> None:
        """Initialize the application-facing crypto backend."""
        self._profile_repository: CryptoProviderProfileRepository = (
            profile_repository or CryptoProviderProfileRepository()
        )
        self._managed_key_repository: CryptoManagedKeyRepository = (
            managed_key_repository or CryptoManagedKeyRepository()
        )
        self._adapter_factory: BackendAdapterFactory = adapter_factory or DefaultBackendAdapterFactory()
        self._protected_import_operations = ProtectedImportKeyOperations()

    def verify_provider(self) -> None:
        """Validate that the configured instance backend can be loaded and used."""
        profile = self._get_configured_profile()
        adapter = self._build_adapter(profile)
        started_at = perf_counter()
        try:
            adapter.verify_provider()
        except (CryptoError, DatabaseError, DjangoValidationError, RuntimeError, TypeError, ValueError) as exc:
            audit_crypto_backend_operation(
                operation='verify_provider',
                target=profile,
                target_display=self._profile_target_display(profile),
                started_at=started_at,
                status='error',
                profile=profile,
                error=exc,
            )
            raise
        else:
            audit_crypto_backend_operation(
                operation='verify_provider',
                target=profile,
                target_display=self._profile_target_display(profile),
                started_at=started_at,
                status='success',
                profile=profile,
            )
        finally:
            adapter.close()

    def generate_managed_key(self, *, alias: str, key_spec: KeySpec, policy: KeyPolicy) -> ManagedKeyRef:
        """Generate a managed key using the configured instance backend."""
        profile = self._get_configured_profile()
        capability_report = BackendCapabilityService(
            profile_repository=self._profile_repository,
            adapter_factory=self._adapter_factory,
        ).active_report()
        if capability_report.capabilities_known and not capability_report.supports_key_spec(key_spec):
            diagnostics = '; '.join(capability_report.diagnostics) or f'unsupported key spec {key_spec!r}'
            msg = f'The configured crypto backend cannot generate key {alias!r}: {diagnostics}'
            raise UnsupportedKeySpecError(msg)

        adapter = self._build_adapter(profile)
        binding: ManagedKeyBinding | None = None
        managed_key: CryptoManagedKeyModel | None = None
        started_at = perf_counter()
        details = {
            'alias': alias,
            **key_spec_audit_details(key_spec),
            **key_policy_audit_details(policy),
        }

        try:
            raw_binding = adapter.generate_managed_key(alias=alias, key_spec=key_spec, policy=policy)
            binding = self._managed_key_binding_or_error(raw_binding)
            public_key = adapter.get_public_key(binding)
            managed_key = self._managed_key_repository.create_managed_key(
                profile=profile,
                alias=alias,
                provider_label=getattr(binding, 'provider_label', None) or alias,
                binding=binding,
                public_key=public_key,
                policy=policy,
            )
        except (CryptoError, DatabaseError, DjangoValidationError, RuntimeError, TypeError, ValueError) as exc:
            if binding is not None:
                self._cleanup_orphaned_binding(adapter=adapter, alias=alias, binding=binding)
            audit_crypto_backend_operation(
                operation='generate_managed_key',
                target=managed_key or profile,
                target_display=(
                    self._managed_key_target_display(managed_key)
                    if managed_key is not None
                    else self._profile_target_display(profile)
                ),
                started_at=started_at,
                status='error',
                profile=profile,
                managed_key=managed_key,
                details=details,
                error=exc,
            )
            raise
        else:
            if managed_key is None:
                msg = 'Backend generated a key but no managed-key record was persisted.'
                raise ProviderConfigurationError(msg)
            audit_crypto_backend_operation(
                operation='generate_managed_key',
                target=managed_key,
                target_display=self._managed_key_target_display(managed_key),
                started_at=started_at,
                status='success',
                profile=profile,
                managed_key=managed_key,
                details=details,
            )
        finally:
            adapter.close()

        return managed_key.to_managed_key_ref()

    def import_managed_private_key(
        self,
        *,
        alias: str,
        private_key: SupportedImportedPrivateKey,
        policy: KeyPolicy,
    ) -> ManagedKeyRef:
        """Import a private key as an encrypted managed key when policy allows protected imports."""
        profile = self._get_configured_profile()
        started_at = perf_counter()
        algorithm = imported_key_algorithm(private_key)
        public_key = private_key.public_key()
        details = {
            'alias': alias,
            'key_storage': 'protected_import',
            'key_type': algorithm.value,
            **key_policy_audit_details(policy),
        }
        managed_key: CryptoManagedKeyModel | None = None

        try:
            self._validate_protected_import_policy(profile)
            binding = ProtectedImportManagedKeyBinding(
                key_handle=secrets.token_hex(16),
                algorithm=algorithm,
                encrypted_private_key_pkcs8_der_b64=encrypt_imported_private_key(private_key),
                encryption_metadata={
                    'format': 'pkcs8-der-b64',
                    'protection': 'app-secret',
                    'storage': 'protected-import',
                },
                public_key_fingerprint_sha256=self._managed_key_repository.public_key_fingerprint_sha256(public_key),
                signing_execution_mode=policy.signing_execution_mode,
                provider_label=alias,
            )
            managed_key = self._managed_key_repository.create_managed_key(
                profile=profile,
                alias=alias,
                provider_label=alias,
                binding=binding,
                public_key=public_key,
                policy=policy,
            )
        except (CryptoError, DatabaseError, DjangoValidationError, RuntimeError, TypeError, ValueError) as exc:
            audit_crypto_backend_operation(
                operation='import_managed_private_key',
                target=managed_key or profile,
                target_display=(
                    self._managed_key_target_display(managed_key)
                    if managed_key is not None
                    else self._profile_target_display(profile)
                ),
                started_at=started_at,
                status='error',
                profile=profile,
                managed_key=managed_key,
                details=details,
                error=exc,
            )
            raise

        audit_crypto_backend_operation(
            operation='import_managed_private_key',
            target=managed_key,
            target_display=self._managed_key_target_display(managed_key),
            started_at=started_at,
            status='success',
            profile=profile,
            managed_key=managed_key,
            details=details,
        )
        return managed_key.to_managed_key_ref()

    def verify_managed_key(self, key: ManagedKeyRef) -> ManagedKeyVerification:
        """Verify that a managed-key reference still resolves correctly."""
        managed_key = self._load_managed_key(key)
        app_ref = managed_key.to_managed_key_ref()
        started_at = perf_counter()

        try:
            binding = self._managed_key_repository.build_backend_binding(managed_key)
            if isinstance(binding, ProtectedImportManagedKeyBinding):
                protected_import_verification = self._protected_import_operations.verify_managed_key(binding)
                verification_status = protected_import_verification.status
                resolved_public_key_fingerprint_sha256 = (
                    protected_import_verification.resolved_public_key_fingerprint_sha256
                )
            else:
                adapter = self._build_adapter(managed_key.provider_profile)
                try:
                    adapter_verification = adapter.verify_managed_key(binding)
                    verification_status = adapter_verification.status
                    resolved_public_key_fingerprint_sha256 = adapter_verification.resolved_public_key_fingerprint_sha256
                finally:
                    adapter.close()
        except (CryptoError, DatabaseError, DjangoValidationError, RuntimeError, TypeError, ValueError) as exc:
            self._managed_key_repository.mark_error(managed_key=managed_key, error_summary=str(exc))
            audit_crypto_backend_operation(
                operation='verify_managed_key',
                target=managed_key,
                target_display=self._managed_key_target_display(managed_key),
                started_at=started_at,
                status='error',
                profile=managed_key.provider_profile,
                managed_key=managed_key,
                error=exc,
            )
            raise

        if verification_status is ManagedKeyVerificationStatus.PRESENT:
            self._managed_key_repository.mark_verification_success(managed_key=managed_key)
        elif verification_status is ManagedKeyVerificationStatus.MISSING:
            self._managed_key_repository.mark_missing(
                managed_key=managed_key,
                error_summary='Managed key binding is missing from the provider.',
            )
        else:
            self._managed_key_repository.mark_mismatch(
                managed_key=managed_key,
                error_summary='Managed key binding resolved to a different public key.',
            )

        audit_crypto_backend_operation(
            operation='verify_managed_key',
            target=managed_key,
            target_display=self._managed_key_target_display(managed_key),
            started_at=started_at,
            status='success',
            profile=managed_key.provider_profile,
            managed_key=managed_key,
            details={'verification_status': verification_status.value},
        )

        return ManagedKeyVerification(
            key=app_ref,
            status=verification_status,
            resolved_public_key_fingerprint_sha256=resolved_public_key_fingerprint_sha256,
        )

    def get_public_key(self, key: ManagedKeyRef) -> SupportedPublicKey:
        """Load the public key for a managed key."""
        managed_key = self._load_managed_key(key)
        started_at = perf_counter()
        try:
            binding = self._managed_key_repository.build_backend_binding(managed_key)
            if isinstance(binding, ProtectedImportManagedKeyBinding):
                public_key = self._protected_import_operations.get_public_key(binding)
            else:
                adapter = self._build_adapter(managed_key.provider_profile)
                try:
                    public_key = adapter.get_public_key(binding)
                finally:
                    adapter.close()
        except (CryptoError, DatabaseError, DjangoValidationError, RuntimeError, TypeError, ValueError) as exc:
            audit_crypto_backend_operation(
                operation='get_public_key',
                target=managed_key,
                target_display=self._managed_key_target_display(managed_key),
                started_at=started_at,
                status='error',
                profile=managed_key.provider_profile,
                managed_key=managed_key,
                error=exc,
            )
            raise
        else:
            audit_crypto_backend_operation(
                operation='get_public_key',
                target=managed_key,
                target_display=self._managed_key_target_display(managed_key),
                started_at=started_at,
                status='success',
                profile=managed_key.provider_profile,
                managed_key=managed_key,
            )
            return public_key

    def export_private_key_pkcs8(self, key: ManagedKeyRef) -> bytes:
        """Export an explicitly extractable active software key as unencrypted PKCS#8 PEM."""
        managed_key = self._load_managed_key(key)
        self._require_active_managed_key(managed_key, operation='private-key export')
        if managed_key.policy_snapshot.get('extractable') is not True:
            msg = 'The managed private key is not extractable.'
            raise ProviderConfigurationError(msg)
        if managed_key.provider_profile.backend_kind != BackendKind.SOFTWARE:
            msg = 'Managed private-key export is only supported for software backend keys, not PKCS#11 or remote keys.'
            raise ProviderOperationNotImplementedError(msg)
        binding = self._managed_key_repository.build_backend_binding(managed_key)
        if not isinstance(binding, SoftwareManagedKeyBinding):
            msg = 'Managed private-key export requires an encrypted software backend binding.'
            raise ProviderOperationNotImplementedError(msg)
        adapter = self._build_adapter(managed_key.provider_profile)
        try:
            if not isinstance(adapter, SoftwareBackend):
                msg = 'The configured software adapter does not support managed private-key export.'
                raise ProviderOperationNotImplementedError(msg)
            return adapter.export_private_key_pkcs8(binding)
        finally:
            adapter.close()

    def sign(self, *, key: ManagedKeyRef, data: bytes, request: SignRequest) -> bytes:
        """Sign bytes with an active managed key."""
        managed_key = self._load_managed_key(key)
        self._require_active_managed_key(managed_key, operation='signing')
        started_at = perf_counter()
        details = sign_request_audit_details(request, data_length=len(data))
        try:
            policy = KeyPolicy(
                usages=frozenset(KeyUsage(usage) for usage in managed_key.policy_snapshot.get('usages', ())),
            )
            if not policy.can_sign:
                msg = 'The managed key policy does not allow signing.'
                raise ProviderConfigurationError(msg)
            if request.prehashed and managed_key.signing_execution_mode == SigningExecutionMode.COMPLETE_BACKEND:
                msg = 'Complete-backend signing cannot accept prehashed payloads.'
                raise MechanismUnsupportedError(msg)
            binding = self._managed_key_repository.build_backend_binding(managed_key)
            if isinstance(binding, ProtectedImportManagedKeyBinding):
                signature = self._protected_import_operations.sign(key=binding, data=data, request=request)
            else:
                adapter = self._build_adapter(managed_key.provider_profile)
                try:
                    signature = adapter.sign(
                        key=binding,
                        data=data,
                        request=request,
                    )
                finally:
                    adapter.close()
        except (CryptoError, DatabaseError, DjangoValidationError, RuntimeError, TypeError, ValueError) as exc:
            audit_crypto_backend_operation(
                operation='sign',
                target=managed_key,
                target_display=self._managed_key_target_display(managed_key),
                started_at=started_at,
                status='error',
                profile=managed_key.provider_profile,
                managed_key=managed_key,
                details=details,
                error=exc,
            )
            raise
        else:
            audit_crypto_backend_operation(
                operation='sign',
                target=managed_key,
                target_display=self._managed_key_target_display(managed_key),
                started_at=started_at,
                status='success',
                profile=managed_key.provider_profile,
                managed_key=managed_key,
                details=details,
            )
            return signature

    def decrypt(self, *, key: ManagedKeyRef, ciphertext: bytes, request: DecryptRequest) -> bytes:
        """Decrypt bytes with an active managed key."""
        managed_key = self._load_managed_key(key)
        self._require_active_managed_key(managed_key, operation='decryption')
        started_at = perf_counter()
        details = decrypt_request_audit_details(request, data_length=len(ciphertext))
        try:
            policy = KeyPolicy(
                usages=frozenset(KeyUsage(usage) for usage in managed_key.policy_snapshot.get('usages', ())),
            )
            if not policy.can_decrypt:
                msg = 'The managed key policy does not allow decryption.'
                raise ProviderConfigurationError(msg)
            binding = self._managed_key_repository.build_backend_binding(managed_key)
            if isinstance(binding, ProtectedImportManagedKeyBinding):
                plaintext = self._protected_import_operations.decrypt(
                    key=binding, ciphertext=ciphertext, request=request
                )
            else:
                adapter = self._build_adapter(managed_key.provider_profile)
                try:
                    plaintext = adapter.decrypt(key=binding, ciphertext=ciphertext, request=request)
                finally:
                    adapter.close()
        except (CryptoError, DatabaseError, DjangoValidationError, RuntimeError, TypeError, ValueError) as exc:
            audit_crypto_backend_operation(
                operation='decrypt',
                target=managed_key,
                target_display=self._managed_key_target_display(managed_key),
                started_at=started_at,
                status='error',
                profile=managed_key.provider_profile,
                managed_key=managed_key,
                details=details,
                error=exc,
            )
            raise
        else:
            audit_crypto_backend_operation(
                operation='decrypt',
                target=managed_key,
                target_display=self._managed_key_target_display(managed_key),
                started_at=started_at,
                status='success',
                profile=managed_key.provider_profile,
                managed_key=managed_key,
                details=details,
            )
            return plaintext

    def destroy_managed_key(self, key: ManagedKeyRef) -> None:
        """Destroy an unreferenced managed key in the backend and remove its binding record."""
        managed_key = self._load_managed_key(key)
        profile = managed_key.provider_profile
        target_display = self._managed_key_target_display(managed_key)
        started_at = perf_counter()
        try:
            with transaction.atomic():
                managed_key = self._load_managed_key(key, for_update=True)
                binding = self._managed_key_repository.build_backend_binding(managed_key)
                managed_key.delete()
                # Preserve the deleted key's identity for audit entries, including failed provider cleanup.
                managed_key.pk = key.id
                if not isinstance(binding, ProtectedImportManagedKeyBinding):
                    adapter = self._build_adapter(managed_key.provider_profile)
                    try:
                        adapter.destroy_managed_key(binding)
                    finally:
                        adapter.close()
        except (CryptoError, DatabaseError, DjangoValidationError, RuntimeError, TypeError, ValueError) as exc:
            audit_crypto_backend_operation(
                operation='destroy_managed_key',
                target=managed_key,
                target_display=target_display,
                started_at=started_at,
                status='error',
                profile=profile,
                managed_key=managed_key,
                error=exc,
            )
            raise
        else:
            audit_crypto_backend_operation(
                operation='destroy_managed_key',
                target=managed_key,
                target_display=target_display,
                started_at=started_at,
                status='success',
                profile=profile,
                managed_key=managed_key,
            )

    @staticmethod
    def _validate_protected_import_policy(profile: CryptoProviderProfileModel) -> None:
        """Require explicit, unambiguous policy and app-secret protection before importing private keys."""
        from management.models import SecurityConfig  # noqa: PLC0415

        try:
            security_config = SecurityConfig.objects.get()
        except SecurityConfig.DoesNotExist as exc:
            msg = 'Imported private keys are disabled because no SecurityConfig is configured.'
            raise ProviderConfigurationError(msg) from exc
        except SecurityConfig.MultipleObjectsReturned as exc:
            msg = 'Imported private keys are disabled because multiple SecurityConfig rows are configured.'
            raise ProviderConfigurationError(msg) from exc

        if not security_config.allow_imported_private_keys:
            msg = (
                'Imported private keys are disabled. Enable "Allow imported private keys" in '
                'Management > Settings > Security to allow private-key imports.'
            )
            raise ProviderConfigurationError(msg)

        if profile.backend_kind not in {BackendKind.PKCS11, BackendKind.SOFTWARE}:
            msg = 'Imported private keys require an active software or PKCS#11 crypto backend.'
            raise ProviderConfigurationError(msg)

        app_secret_backend = AppSecretBackendModel.get_singleton()
        if app_secret_backend.backend_kind not in {AppSecretBackendKind.PKCS11, AppSecretBackendKind.SOFTWARE}:
            msg = 'Imported private keys require configured application-secret protection.'
            raise ProviderConfigurationError(msg)

        get_app_secret_service().ensure_backend_ready()

    def _get_configured_profile(self) -> CryptoProviderProfileModel:
        """Return the configured instance backend profile or raise a configuration error."""
        try:
            return self._profile_repository.get_configured_profile()
        except CryptoProviderProfileModel.DoesNotExist as exc:
            msg = 'No configured crypto backend profile exists for this Trustpoint instance.'
            raise ProviderConfigurationError(msg) from exc

    def _load_managed_key(self, key: ManagedKeyRef, *, for_update: bool = False) -> CryptoManagedKeyModel:
        """Resolve an application-facing managed-key reference to its stored binding."""
        try:
            return self._managed_key_repository.get_by_id(managed_key_id=key.id, for_update=for_update)
        except CryptoManagedKeyModel.DoesNotExist as exc:
            msg = f'Managed key {key.id} does not exist.'
            raise KeyNotFoundError(msg) from exc

    @staticmethod
    def _require_active_managed_key(managed_key: CryptoManagedKeyModel, *, operation: str) -> None:
        """Fail closed when a managed key has not passed provider verification."""
        if managed_key.status == ManagedKeyStatus.ACTIVE:
            return
        msg = (
            f'Managed key {managed_key.alias!r} cannot be used for {operation}: '
            f'verification status is {managed_key.status!r}.'
        )
        raise ProviderConfigurationError(msg)

    def _build_adapter(self, profile_model: CryptoProviderProfileModel) -> ManagedKeyBackendAdapter:
        """Build a backend-kind-specific adapter for a persisted provider profile."""
        return cast('ManagedKeyBackendAdapter', self._adapter_factory.build(profile_model))

    @staticmethod
    def _profile_target_display(profile: CryptoProviderProfileModel) -> str:
        """Return a stable audit display label for a provider profile."""
        return f'Crypto backend profile: {profile.name}'

    @staticmethod
    def _managed_key_target_display(managed_key: CryptoManagedKeyModel) -> str:
        """Return a stable audit display label for a managed key."""
        return f'Managed crypto key: {managed_key.alias}'

    @staticmethod
    def _managed_key_binding_or_error(binding: object) -> ManagedKeyBinding:
        """Return a concrete managed-key binding or raise a configuration error."""
        if isinstance(
            binding,
            (
                Pkcs11ManagedKeyBinding,
                SoftwareManagedKeyBinding,
                RestManagedKeyBinding,
                ProtectedImportManagedKeyBinding,
            ),
        ):
            return binding

        msg = f'Backend adapter returned unsupported managed-key binding type {type(binding).__name__}.'
        raise ProviderConfigurationError(msg)

    def _cleanup_orphaned_binding(
        self,
        *,
        adapter: ManagedKeyBackendAdapter,
        alias: str,
        binding: ManagedKeyBinding,
    ) -> None:
        """Best-effort cleanup of a generated key if DB persistence fails."""
        try:
            adapter.destroy_managed_key(binding)
        except (CryptoError, RuntimeError, TypeError, ValueError) as exc:
            self.logger.warning(
                'Failed to clean up orphaned managed key for alias %r after persistence failure: %s',
                alias,
                exc,
            )
