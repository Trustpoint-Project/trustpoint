# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('devices', '0003_tp_v1_0_2'),
        ('pki', '0010_tp_v1_0_5'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AddField(
            model_name='issuedcredentialmodel',
            name='renewed_from',
            field=models.ForeignKey(
                blank=True,
                help_text='Previous credential explicitly replaced by this renewal.',
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='renewals',
                to='pki.issuedcredentialmodel',
                verbose_name='Renewed from',
            ),
        ),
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
        migrations.AddField(
            model_name='carollovermodel',
            name='baseline_bundle_sequences',
            field=models.JSONField(
                blank=True,
                default=dict,
                help_text='Bundle sequence per trust domain when preparation started.',
                verbose_name='Baseline Bundle Sequences',
            ),
        ),
        migrations.AddField(
            model_name='carollovermodel',
            name='emergency_removal_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='carollovermodel',
            name='emergency_removal_by',
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='+',
                to=settings.AUTH_USER_MODEL,
            ),
        ),
        migrations.AddField(
            model_name='carollovermodel',
            name='emergency_removal_reason',
            field=models.TextField(blank=True, default=''),
        ),
        migrations.AddField(
            model_name='carollovermodel',
            name='unmanaged_consumers_confirmed_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='carollovermodel',
            name='unmanaged_consumers_confirmed_by',
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='+',
                to=settings.AUTH_USER_MODEL,
            ),
        ),
        migrations.AddField(
            model_name='domainmodel',
            name='bundle_published_at',
            field=models.DateTimeField(editable=False, null=True),
        ),
    ]
