# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Public, read-only Margo discovery and SPIFFE trust bundles."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from django.conf import settings
from django.db import transaction
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils.cache import get_conditional_response
from django.views.decorators.http import require_safe
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from jwt.exceptions import InvalidKeyError
from trustpoint_core.oid import PublicKeyAlgorithmOid

from pki.models.domain import DomainModel
from pki.services.ca_rollover import CaRolloverService
from util.client_address import client_address
from util.rate_limit import increment_counter_below

if TYPE_CHECKING:
    from django.http import HttpRequest

    from pki.models.ca import CaModel


def _published_domain(request: HttpRequest, slug: str, *, spiffe: bool = False) -> DomainModel:
    if not request.is_secure() or (not spiffe and slug not in settings.TRUSTPOINT_MARGO_DOMAINS):
        raise Http404
    expected_host = urlsplit(settings.TRUSTPOINT_PUBLIC_ORIGIN).netloc.lower().removesuffix(':443')
    if request.get_host().lower().removesuffix(':443') != expected_host:
        raise Http404
    domains = DomainModel.objects.select_related('issuing_ca__credential')
    if spiffe:
        domains = domains.filter(spiffe_bundle_enabled=True)
    return get_object_or_404(
        domains,
        unique_name=slug,
        is_active=True,
    )


def _require_ca_signer(certificate: x509.Certificate) -> None:
    if not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        msg = 'Certificate must be a CA certificate.'
        raise ValueError(msg)
    try:
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        usage = None
    if usage is not None and not usage.key_cert_sign:
        msg = 'CA certificate must permit certificate signing.'
        raise ValueError(msg)


def _issued_by(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    if certificate.issuer != issuer.subject:
        return False
    try:
        _require_ca_signer(issuer)
        certificate.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError, x509.ExtensionNotFound, UnsupportedAlgorithm):
        return False
    return True


def _root_anchor(ca: CaModel) -> x509.Certificate:
    certificate = ca.get_certificate()
    if certificate is None:
        msg = 'The domain CA has no certificate.'
        raise ValueError(msg)
    credential = ca.get_credential()
    if credential is not None:
        candidates = set(credential.get_certificate_chain())
    elif ca.chain_truststore is not None:
        candidates = set(ca.chain_truststore.get_certificate_collection_serializer().as_crypto())
    else:
        candidates = set()

    # Follow the signed CA path, including for upstream truststores with unrelated certificates.
    while not _issued_by(certificate, certificate):
        candidates.discard(certificate)
        issuers = [candidate for candidate in candidates if _issued_by(certificate, candidate)]
        if len(issuers) != 1:
            msg = 'The domain CA has no unambiguous chain to a self-signed root.'
            raise ValueError(msg)
        [certificate] = issuers
    return certificate


def _domain_anchors(domain: DomainModel) -> list[x509.Certificate]:
    ca = domain.issuing_ca
    if ca is None:
        msg = 'The domain has no issuing CA.'
        raise ValueError(msg)
    rollover = CaRolloverService.get_rollovers_distributing_trust({ca.pk}).get(ca.pk)
    anchors = [_root_anchor(ca)]
    if rollover is not None and rollover.new_issuing_ca is not None:
        anchors.append(_root_anchor(rollover.new_issuing_ca))
    return list(dict.fromkeys(anchors))


def _anchor_jwk(certificate: x509.Certificate) -> dict[str, object]:
    _require_ca_signer(certificate)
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


def _rate_limited(request: HttpRequest, endpoint: str) -> HttpResponse | None:
    """Apply the shared per-client fixed-window budget to a trust endpoint."""
    limit = int(getattr(settings, 'TRUSTPOINT_MARGO_RATE_PER_MINUTE', 60))
    minute = int(time.time()) // 60
    key = f'margo-rate:{endpoint}:{client_address(request)}:{minute}'
    if increment_counter_below(key, limit):
        return None
    response = HttpResponse(status=429)
    response.headers['Retry-After'] = '60'
    response.headers['Cache-Control'] = 'no-store'
    return response


def _json_response(request: HttpRequest, payload: dict[str, object]) -> HttpResponse:
    response = JsonResponse(payload)
    etag = f'"{hashlib.sha256(response.content).hexdigest()}"'
    response.headers['ETag'] = etag
    response.headers['Cache-Control'] = 'no-cache'
    return get_conditional_response(request, etag=etag, response=response) or response


def _bundle_sequence(domain: DomainModel, digest: str) -> int:
    with transaction.atomic():
        row = (
            DomainModel.objects.select_for_update()
            .only('pk', 'margo_bundle_sequence', 'margo_bundle_digest')
            .get(pk=domain.pk)
        )
        if row.margo_bundle_digest == digest:
            return row.margo_bundle_sequence
        sequence = row.margo_bundle_sequence + 1
        DomainModel.objects.filter(pk=row.pk).update(
            margo_bundle_sequence=sequence,
            margo_bundle_digest=digest,
        )
        return sequence


@require_safe
def discovery(request: HttpRequest, slug: str | None = None) -> HttpResponse:
    """Return one trust domain and its canonical bundle URL."""
    limited = _rate_limited(request, 'discovery')
    if limited is not None:
        return limited
    slug = slug if slug is not None else settings.TRUSTPOINT_MARGO_DEFAULT_DOMAIN
    domain = _published_domain(request, slug)
    bundle_path = reverse('margo-bundle', kwargs={'slug': slug})
    return _json_response(
        request,
        {
            'trustDomain': domain.unique_name,
            'trustBundleUri': f'{settings.TRUSTPOINT_PUBLIC_ORIGIN}{bundle_path}',
        },
    )


@require_safe
def bundle(request: HttpRequest, slug: str, *, spiffe: bool = False) -> HttpResponse:
    """Return the public trust anchors from the domain's CA chains."""
    limited = _rate_limited(request, 'bundle')
    if limited is not None:
        return limited
    domain = _published_domain(request, slug, spiffe=spiffe)
    try:
        keys = [_anchor_jwk(certificate) for certificate in _domain_anchors(domain)]
    except (
        ValueError,
        x509.ExtensionNotFound,
        x509.DuplicateExtension,
        InvalidKeyError,
        UnsupportedAlgorithm,
    ) as exc:
        # A partial bundle would replace the client's complete set of anchors.
        raise Http404 from exc
    bundle: dict[str, object] = {
        'keys': keys,
        'spiffe_refresh_hint': settings.TRUSTPOINT_MARGO_REFRESH_HINT,
    }
    canonical = json.dumps(bundle, sort_keys=True, separators=(',', ':')).encode()
    sequence = _bundle_sequence(domain, hashlib.sha256(canonical).hexdigest())
    return _json_response(request, {'spiffe_sequence': sequence, **bundle})
