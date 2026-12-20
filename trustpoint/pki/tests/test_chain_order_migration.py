# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Backfill repair for certificate chain order."""

from importlib import import_module
from types import SimpleNamespace

from cryptography import x509
from django.apps import apps
from django.db import connection

from pki.models import CertificateModel, CredentialModel
from pki.models.credential import CertificateChainOrderModel
from pki.util.x509 import CertificateGenerator


def test_migration_reorders_root_first_chain() -> None:
    """A stored chain with root before its issuer is repaired from verified issuer links."""
    root, root_key = CertificateGenerator.create_root_ca('Migration Root')
    intermediate, intermediate_key = CertificateGenerator.create_issuing_ca(
        root_key, 'Migration Root', 'Migration Intermediate'
    )
    issuing, issuing_key = CertificateGenerator.create_issuing_ca(
        intermediate_key, 'Migration Intermediate', 'Migration Issuing'
    )
    leaf, _leaf_key = CertificateGenerator.create_ee(issuing_key, issuing.subject, 'Migration Leaf')
    leaf_model = CertificateModel.save_certificate(leaf)
    credential = CredentialModel.objects.create(
        certificate=leaf_model, credential_type=CredentialModel.CredentialTypeChoice.ISSUED_CREDENTIAL
    )
    for order, certificate in enumerate([issuing, root, intermediate]):
        CertificateChainOrderModel.objects.create(
            credential=credential,
            primary_certificate=leaf_model,
            order=order,
            certificate=CertificateModel.save_certificate(certificate),
        )

    migration = import_module('pki.migrations.0010_tp_v1_0_5')
    migration.repair_certificate_chain_order(apps, SimpleNamespace(connection=connection))

    names = [
        x509.load_pem_x509_certificate(row.certificate.cert_pem.encode())
        .subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0]
        .value
        for row in credential.ordered_certificate_chain_queryset.select_related('certificate')
    ]
    assert names == ['Migration Issuing', 'Migration Intermediate', 'Migration Root']
