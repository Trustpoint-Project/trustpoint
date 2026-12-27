# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""SPIFFE identity assignment resolution and request enforcement."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pki.models.spiffe import SpiffeIdentityAssignmentModel
from pki.util.spiffe import parse_spiffe_id, validate_identity_namespace

if TYPE_CHECKING:
    from devices.models import DeviceModel
    from pki.models import CertificateProfileModel, DomainModel
    from request.request_context import BaseCertificateRequestContext


def find_spiffe_assignment(
    device: DeviceModel | None, profile: CertificateProfileModel | None, domain: DomainModel | None
) -> SpiffeIdentityAssignmentModel | None:
    """Resolve the current assignment independently of the form preview."""
    if domain is None or not domain.spiffe_enabled or device is None or profile is None:
        return None
    return SpiffeIdentityAssignmentModel.objects.filter(device=device, certificate_profile=profile).first()


def _uri_sans(validated_request: dict[str, Any]) -> list[str]:
    extensions = validated_request.get('extensions')
    if not isinstance(extensions, dict):
        return []
    san = extensions.get('subject_alternative_name')
    if not isinstance(san, dict):
        return []
    uris = san.get('uris')
    if not isinstance(uris, list):
        return []
    return [uri for uri in uris if isinstance(uri, str)]


def prepare_spiffe_request(context: BaseCertificateRequestContext) -> None:
    """Resolve the assignment and enforce opt-in rules for the generic SPIFFE profile."""
    domain = context.domain or (context.device.domain if context.device is not None else None)
    context.spiffe_assignment = find_spiffe_assignment(context.device, context.certificate_profile_model, domain)
    if context.certificate_profile_model is None or context.certificate_profile_model.unique_name != 'spiffe_x509_svid':
        return
    if domain is None or not domain.spiffe_enabled:
        msg = 'SPIFFE issuance is not enabled for this domain.'
        raise ValueError(msg)
    if context.spiffe_assignment is None:
        msg = 'No SPIFFE identity assignment exists for this device and profile.'
        raise ValueError(msg)


def _legacy_margo_identity(context: BaseCertificateRequestContext, domain: DomainModel, uri: str) -> bool:
    """Preserve only the two shipped Margo identities in domains without assignment enforcement."""
    if context.device is None or context.certificate_profile_model is None:
        return False
    base = f'spiffe://{domain.unique_name}/margo/wfm/wfm'
    expected = {
        'margo_wfm': base,
        'margo_wfm_client': f'{base}/client/{context.device.rfc_4122_uuid}',
    }
    return expected.get(context.certificate_profile_model.unique_name) == uri


def _validate_assignment(context: BaseCertificateRequestContext, domain: DomainModel, spiffe_uri: str) -> None:
    assignment = context.spiffe_assignment
    if assignment is None:
        msg = 'No SPIFFE identity assignment exists for this device and profile.'
        raise ValueError(msg)
    if not assignment.enabled:
        msg = 'The SPIFFE identity assignment is disabled.'
        raise ValueError(msg)
    if (
        context.device is None
        or assignment.device_id != context.device.pk
        or context.certificate_profile_model is None
        or assignment.certificate_profile_id != context.certificate_profile_model.pk
    ):
        msg = 'The SPIFFE identity assignment does not match this device and profile.'
        raise ValueError(msg)
    if assignment.trust_domain != domain.unique_name:
        msg = 'The SPIFFE identity assignment trust domain does not match the domain.'
        raise ValueError(msg)
    if spiffe_uri != assignment.spiffe_id:
        msg = 'The requested SPIFFE ID does not match the authorized assignment.'
        raise ValueError(msg)


def enforce_spiffe_identity(context: BaseCertificateRequestContext, validated_request: dict[str, Any]) -> None:
    """Validate the final resolved request against SPIFFE rules and the device assignment."""
    uris = _uri_sans(validated_request)
    spiffe_uris = [uri for uri in uris if uri.lower().startswith('spiffe:')]
    profile = context.certificate_profile_model
    if not spiffe_uris and (profile is None or profile.unique_name != 'spiffe_x509_svid'):
        return

    if len(uris) != 1 or len(spiffe_uris) != 1:
        msg = 'A SPIFFE certificate must contain exactly one URI SAN.'
        raise ValueError(msg)
    _, path = parse_spiffe_id(spiffe_uris[0])
    validate_identity_namespace(path)

    domain = context.domain or (context.device.domain if context.device is not None else None)
    if domain is not None and not domain.spiffe_enabled and _legacy_margo_identity(context, domain, spiffe_uris[0]):
        return
    if domain is None or not domain.spiffe_enabled:
        msg = 'SPIFFE issuance is not enabled for this domain.'
        raise ValueError(msg)
    _validate_assignment(context, domain, spiffe_uris[0])
