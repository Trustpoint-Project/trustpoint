# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""SPIFFE identity assignment resolution and request enforcement."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import TYPE_CHECKING, Any

from django.db import transaction

from pki.models.domain import DomainModel
from pki.models.spiffe import SpiffeIdentityAssignmentModel
from pki.util.spiffe import parse_spiffe_id, validate_identity_namespace

if TYPE_CHECKING:
    from devices.models import DeviceModel
    from pki.models import CertificateProfileModel
    from request.request_context import BaseCertificateRequestContext


def assignments_with_holders(
    domain: DomainModel,
) -> list[tuple[SpiffeIdentityAssignmentModel, list[SpiffeIdentityAssignmentModel]]]:
    """Group enabled holders by identity across all profiles in the trust domain."""
    assignments = list(
        SpiffeIdentityAssignmentModel.objects.filter(trust_domain=domain.unique_name)
        .select_related('device', 'certificate_profile')
        .order_by('device__common_name', 'path')
    )
    by_path: dict[str, dict[int, SpiffeIdentityAssignmentModel]] = defaultdict(dict)
    for assignment in assignments:
        if assignment.enabled:
            by_path[assignment.path][assignment.device_id] = assignment
    return [
        (
            assignment,
            [other for device_id, other in by_path[assignment.path].items() if device_id != assignment.device_id],
        )
        for assignment in assignments
    ]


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


def ensure_no_unconfirmed_shared_holder(
    *,
    trust_domain: str,
    path: str,
    confirm_shared: bool,
    exclude_pk: int | None = None,
) -> None:
    """Reject an unconfirmed shared assignment when another enabled holder exists."""
    if confirm_shared:
        return
    holders = SpiffeIdentityAssignmentModel.objects.filter(
        trust_domain=trust_domain,
        path=path,
        enabled=True,
    ).select_related('device')
    if exclude_pk is not None:
        holders = holders.exclude(pk=exclude_pk)
    holder = holders.first()
    if holder is not None:
        msg = (
            f'SPIFFE ID spiffe://{trust_domain}/{path} is already held by device '
            f'"{holder.device.common_name}". Confirm shared identity assignment to continue.'
        )
        raise ValueError(msg)


def suggest_spiffe_path(device: DeviceModel, certificate_profile: CertificateProfileModel) -> str:
    """Suggest a default authorized path from the device and profile information."""
    if certificate_profile.unique_name == 'margo_wfm':
        return 'margo/wfm/wfm'
    if certificate_profile.unique_name == 'margo_wfm_client':
        return f'margo/wfm/wfm/client/{device.rfc_4122_uuid}'
    common_name = re.sub(r'[^a-z0-9._-]+', '-', device.common_name.strip().lower()).strip('-._')
    segment = common_name or str(device.rfc_4122_uuid)
    return f'device/{segment}'


def create_spiffe_assignment(
    *,
    device: DeviceModel,
    certificate_profile: CertificateProfileModel,
    path: str,
    confirm_shared: bool = False,
    enabled: bool = True,
) -> SpiffeIdentityAssignmentModel:
    """Create an assignment, requiring confirmation when another device holds the identity."""
    if device.domain is None:
        msg = 'The device must belong to a domain before a SPIFFE identity can be assigned.'
        raise ValueError(msg)
    trust_domain = device.domain.unique_name
    with transaction.atomic():
        DomainModel.objects.select_for_update().filter(unique_name=trust_domain).first()
        if enabled:
            ensure_no_unconfirmed_shared_holder(
                trust_domain=trust_domain,
                path=path,
                confirm_shared=confirm_shared,
            )
        return SpiffeIdentityAssignmentModel.objects.create(
            device=device,
            trust_domain=trust_domain,
            path=path,
            certificate_profile=certificate_profile,
            enabled=enabled,
        )


def update_spiffe_assignment(
    *,
    assignment: SpiffeIdentityAssignmentModel,
    certificate_profile: CertificateProfileModel,
    path: str,
    enabled: bool,
    confirm_shared: bool = False,
) -> SpiffeIdentityAssignmentModel:
    """Update an assignment, requiring confirmation when the identity is shared."""
    with transaction.atomic():
        DomainModel.objects.select_for_update().filter(unique_name=assignment.trust_domain).first()
        if enabled:
            ensure_no_unconfirmed_shared_holder(
                trust_domain=assignment.trust_domain,
                path=path,
                confirm_shared=confirm_shared,
                exclude_pk=assignment.pk,
            )
        assignment.certificate_profile = certificate_profile
        assignment.path = path
        assignment.enabled = enabled
        assignment.save()
        return assignment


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
