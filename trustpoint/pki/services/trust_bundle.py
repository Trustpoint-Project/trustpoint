# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Build and version the public SPIFFE trust bundle."""

from __future__ import annotations

import base64
import hashlib
import json

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from jwt.exceptions import InvalidKeyError
from trustpoint_core.oid import PublicKeyAlgorithmOid

from pki.models.domain import DomainModel
from pki.services.ca_chain import require_ca_signer, root_anchor


def domain_anchors(domain: DomainModel) -> list[x509.Certificate]:
    """Return distinct roots for the current trust distribution phase."""
    from pki.services.ca_rollover import CaRolloverService  # noqa: PLC0415

    ca = domain.issuing_ca
    if ca is None:
        msg = 'The domain has no issuing CA.'
        raise ValueError(msg)
    rollover = CaRolloverService.get_rollovers_distributing_trust({ca.pk}).get(ca.pk)
    anchors = [root_anchor(ca)]
    if rollover is not None and rollover.new_issuing_ca is not None:
        anchors.append(root_anchor(rollover.new_issuing_ca))
    return list(dict.fromkeys(anchors))


def _anchor_jwk(certificate: x509.Certificate) -> dict[str, object]:
    require_ca_signer(certificate)
    public_key = certificate.public_key()
    jwk: dict[str, object]
    if isinstance(public_key, rsa.RSAPublicKey):
        jwk = RSAAlgorithm.to_jwk(public_key, as_dict=True)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        jwk = ECAlgorithm.to_jwk(public_key, as_dict=True)
    elif isinstance(public_key, (mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey)):
        jwk = {
            'kty': 'AKP',
            'alg': PublicKeyAlgorithmOid.from_public_key(public_key).verbose_name,
            'pub': base64.urlsafe_b64encode(public_key.public_bytes_raw()).decode('ascii').rstrip('='),
        }
    else:
        msg = 'Unsupported trust anchor key type.'
        raise UnsupportedAlgorithm(msg)
    jwk.pop('key_ops', None)
    der = certificate.public_bytes(serialization.Encoding.DER)
    return {**jwk, 'use': 'x509-svid', 'x5c': [base64.b64encode(der).decode('ascii')]}


@transaction.atomic
def publish_bundle(domain: DomainModel, *, preparing: bool = False) -> dict[str, object]:
    """Version the exact payload available to consumers under the domain lock."""
    row = DomainModel.objects.select_for_update().get(pk=domain.pk)
    if not row.bundle_available:
        msg = 'Trust bundle publication is disabled.'
        raise ValueError(msg)
    try:
        keys = [_anchor_jwk(certificate) for certificate in domain_anchors(row)]
    except (x509.ExtensionNotFound, x509.DuplicateExtension, InvalidKeyError, UnsupportedAlgorithm) as exc:
        msg = 'Cannot publish a complete trust bundle.'
        raise ValueError(msg) from exc
    bundle: dict[str, object] = {'keys': keys, 'spiffe_refresh_hint': settings.TRUSTPOINT_MARGO_REFRESH_HINT}
    digest = hashlib.sha256(json.dumps(bundle, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    changed = row.margo_bundle_digest != digest
    if changed or preparing or row.bundle_published_at is None:
        row.margo_bundle_sequence += int(changed)
        DomainModel.objects.filter(pk=row.pk).update(
            margo_bundle_sequence=row.margo_bundle_sequence,
            margo_bundle_digest=digest,
            bundle_published_at=timezone.now(),
        )
    return {'spiffe_sequence': row.margo_bundle_sequence, **bundle}
