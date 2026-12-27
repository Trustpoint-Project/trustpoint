# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Handles Request Conversion to JSON and Profile Validation."""

import json
from typing import Any

from cryptography import x509
from pydantic_core import ValidationError

from cmp.util import PKIFailureInfo as CMPErrs
from pki.services.csr import csr_to_request
from pki.services.spiffe import enforce_spiffe_identity, prepare_spiffe_request
from pki.util.cert_profile import JSONProfileVerifier, ProfileValidationError, enforce_profile_validity
from pki.util.cert_req_converter import JSONCertRequestConverter
from request.request_context import BaseCertificateRequestContext, BaseRequestContext, ManualCredentialRequestContext
from request.template_vars import TemplateVariableResolver, resolve_template_variables
from trustpoint.logger import LoggerMixin


class ProfileValidator(LoggerMixin):
    """Converts and validates certificate requests against profiles."""

    @classmethod
    def _build_cert_request_json(cls, context: BaseCertificateRequestContext) -> dict[str, Any]:
        if context.csr_strict:
            if not isinstance(context.cert_requested, x509.CertificateSigningRequest):
                exc_msg = 'Strict CSR validation requires a certificate signing request.'
                raise ValueError(exc_msg)
            return csr_to_request(context.cert_requested)
        cert_request_json = JSONCertRequestConverter.to_json(context.cert_requested)
        # Builder conversion omits validity; retain the form's relative values for profile enforcement.
        if isinstance(context, ManualCredentialRequestContext) and context.requested_validity is not None:
            cert_request_json['validity'] = context.requested_validity
        return cert_request_json

    @classmethod
    def _load_profile(cls, context: BaseCertificateRequestContext) -> dict[str, Any]:
        profile_model = context.certificate_profile_model
        if profile_model is None:
            msg = 'Certificate profile model is not set in the context.'
            raise ValueError(msg)
        try:
            cert_profile = profile_model.profile
        except json.JSONDecodeError as e:
            exc_msg = f'Error decoding certificate profile JSON: {e}'
            context.error('Certificate profile data is corrupted.', http_status=500, cmp_code=CMPErrs.UNACCEPTED_POLICY)
            raise ValueError(exc_msg) from e
        if context.csr_strict:
            cert_profile = {**cert_profile, 'reject_mods': True}
        return cert_profile

    @classmethod
    def validate(cls, context: BaseRequestContext) -> None:
        """Validates the certificate request against the profile.

        Args:
            context (BaseRequestContext): The request context containing the certificate request.
        """
        if not isinstance(context, BaseCertificateRequestContext):
            exc_msg = 'Profile validation can only be performed on certificate request contexts.'
            context.error(
                'Invalid request context for profile validation.', http_status=500, cmp_code=CMPErrs.SYSTEM_FAILURE
            )
            raise TypeError(exc_msg)

        cert_request_json = cls._build_cert_request_json(context)
        cls.logger.info('Cert Request JSON: %s', cert_request_json)

        if not context.certificate_profile_model:
            exc_msg = 'Certificate profile model is not set in the context.'
            context.error(
                'Corresponding certificate profile is missing.', http_status=422, cmp_code=CMPErrs.UNACCEPTED_POLICY
            )
            raise ValueError(exc_msg)

        try:
            prepare_spiffe_request(context)
        except ValueError as e:
            context.error(str(e), http_status=403, cmp_code=CMPErrs.UNACCEPTED_POLICY)
            raise

        cert_profile = cls._load_profile(context)

        try:
            verifier = JSONProfileVerifier(cert_profile)
            if context.csr_strict:
                TemplateVariableResolver.resolve_fixed_uri_sans(verifier.get_profile(), context)
            validated_request = verifier.apply_profile_to_request(cert_request_json)
            validated_request = resolve_template_variables(validated_request, context)
            enforce_profile_validity(
                validated_request.get('validity') or {},
                context.certificate_profile_model.credential_type,
            )
        except (ValidationError, ProfileValidationError, ValueError) as e:
            exc_msg = f'Certificate request validation against profile failed: {e}'
            context.error(
                'Request does not match the certificate profile.', http_status=400, cmp_code=CMPErrs.UNACCEPTED_POLICY
            )
            raise ValueError(exc_msg) from e

        try:
            enforce_spiffe_identity(context, validated_request)
        except ValueError as e:
            context.error(str(e), http_status=403, cmp_code=CMPErrs.UNACCEPTED_POLICY)
            raise

        cls.logger.info('Validated Cert Request JSON: %s', validated_request)

        context.cert_requested_profile_validated = JSONCertRequestConverter.from_json(
            validated_request,
        )
