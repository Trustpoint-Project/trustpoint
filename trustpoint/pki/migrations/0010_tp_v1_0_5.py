# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Repair certificate chain rows stored out of issuer order."""

from __future__ import annotations

from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from django.db import migrations


def _is_directly_issued_by(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Return whether ``issuer`` directly signed ``certificate``."""
    if certificate == issuer:
        return False
    try:
        certificate.verify_directly_issued_by(issuer)
    except (InvalidSignature, TypeError, UnsupportedAlgorithm, ValueError):
        return False
    return True


def _ordered_rows(primary: x509.Certificate, rows: list[Any], certificates: dict[int, x509.Certificate]) -> list[Any]:
    """Follow verified issuer links from primary certificate, keeping unknown extras last."""
    remaining = list(rows)
    ordered: list[Any] = []
    current = primary
    while remaining:
        issuer_row = next(
            (row for row in remaining if _is_directly_issued_by(current, certificates[row.certificate_id])), None
        )
        if issuer_row is None:
            break
        ordered.append(issuer_row)
        remaining.remove(issuer_row)
        current = certificates[issuer_row.certificate_id]
    return [*ordered, *remaining]


def repair_certificate_chain_order(apps: Any, schema_editor: Any) -> None:
    """Reorder each recorded chain when its certificates form verified issuer links."""
    alias = schema_editor.connection.alias
    order_model = apps.get_model('pki', 'CertificateChainOrderModel')
    cert_model = apps.get_model('pki', 'CertificateModel')
    groups: dict[tuple[int, int], list[Any]] = {}
    for row in order_model.objects.using(alias).order_by('credential_id', 'primary_certificate_id', 'order'):
        groups.setdefault((row.credential_id, row.primary_certificate_id), []).append(row)

    needed = {
        cert_id
        for (_, primary_id), rows in groups.items()
        if len(rows) > 1
        for cert_id in [primary_id, *(row.certificate_id for row in rows)]
    }
    if not needed:
        return
    certificates: dict[int, x509.Certificate] = {}
    for pk, pem in cert_model.objects.using(alias).filter(pk__in=needed).values_list('pk', 'cert_pem'):
        try:
            certificates[pk] = x509.load_pem_x509_certificate(pem.encode())
        except ValueError:
            continue

    for (_, primary_id), rows in groups.items():
        if len(rows) < 2 or primary_id not in certificates:
            continue
        if any(row.certificate_id not in certificates for row in rows):
            continue
        ordered = _ordered_rows(certificates[primary_id], rows, certificates)
        if [row.pk for row in ordered] == [row.pk for row in rows]:
            continue
        offset = max(row.order for row in rows) + len(rows) + 1
        for row in rows:
            order_model.objects.using(alias).filter(pk=row.pk).update(order=row.order + offset)
        for position, row in enumerate(ordered):
            order_model.objects.using(alias).filter(pk=row.pk).update(order=position)


class Migration(migrations.Migration):
    dependencies = [
        ('pki', '0009_tp_v1_0_4'),
    ]

    operations = [
        migrations.RunPython(repair_certificate_chain_order, migrations.RunPython.noop),
    ]
