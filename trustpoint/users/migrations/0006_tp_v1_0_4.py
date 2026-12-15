# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('auth', '0012_alter_user_first_name_max_length'),
        ('management', '0008_tp_v1_0_4'),
        ('users', '0005_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='trustpointuser',
            name='oidc_issuer',
            field=models.URLField(
                blank=True,
                default='',
                help_text='Issuer of the external identity provider bound to this account.',
                max_length=255,
                verbose_name='single sign-on issuer',
            ),
        ),
        migrations.AddField(
            model_name='trustpointuser',
            name='oidc_subject',
            field=models.CharField(
                blank=True,
                default='',
                help_text='Subject identifier the identity provider asserts for this account.',
                max_length=255,
                verbose_name='single sign-on subject',
            ),
        ),
        migrations.AddConstraint(
            model_name='trustpointuser',
            constraint=models.UniqueConstraint(
                condition=models.Q(('oidc_subject__gt', '')),
                fields=('oidc_issuer', 'oidc_subject'),
                name='unique_oidc_identity',
            ),
        ),
    ]
