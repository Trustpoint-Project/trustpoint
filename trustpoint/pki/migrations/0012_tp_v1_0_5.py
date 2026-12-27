# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('devices', '0003_tp_v1_0_2'),
        ('pki', '0011_tp_v1_0_5'),
    ]

    operations = [
        migrations.AddField(
            model_name='domainmodel',
            name='spiffe_bundle_enabled',
            field=models.BooleanField(
                default=False,
                help_text='Publish this domain trust anchors for SPIFFE consumers.',
                verbose_name='SPIFFE bundle publication',
            ),
        ),
        migrations.AddField(
            model_name='domainmodel',
            name='spiffe_enabled',
            field=models.BooleanField(
                default=False,
                help_text='Allow assigned SPIFFE identities to be issued in this domain.',
                verbose_name='SPIFFE issuance',
            ),
        ),
        migrations.CreateModel(
            name='SpiffeIdentityAssignmentModel',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('trust_domain', models.CharField(max_length=255, verbose_name='Trust Domain')),
                ('path', models.CharField(max_length=512, verbose_name='Authorized Path')),
                ('enabled', models.BooleanField(default=True, verbose_name='Enabled')),
                ('created_at', models.DateTimeField(auto_now_add=True, verbose_name='Created')),
                ('updated_at', models.DateTimeField(auto_now=True, verbose_name='Updated')),
                (
                    'certificate_profile',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name='spiffe_assignments',
                        to='pki.certificateprofilemodel',
                        verbose_name='Certificate Profile',
                    ),
                ),
                (
                    'device',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name='spiffe_assignments',
                        to='devices.devicemodel',
                        verbose_name='Device',
                    ),
                ),
            ],
            options={
                'verbose_name': 'SPIFFE Identity Assignment',
                'verbose_name_plural': 'SPIFFE Identity Assignments',
                'indexes': [
                    models.Index(
                        fields=['trust_domain', 'path', 'certificate_profile'], name='spiffe_identity_holder_idx'
                    )
                ],
                'constraints': [
                    models.UniqueConstraint(
                        fields=('device', 'certificate_profile'), name='unique_spiffe_assignment_device_profile'
                    )
                ],
            },
        ),
    ]
