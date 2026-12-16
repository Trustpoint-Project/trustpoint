# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('pki', '0006_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddConstraint(
            model_name='certificatemodel',
            constraint=models.UniqueConstraint(
                fields=('issuer_public_bytes', 'serial_number'), name='pki_cert_unique_issuer_serial'
            ),
        ),
    ]
