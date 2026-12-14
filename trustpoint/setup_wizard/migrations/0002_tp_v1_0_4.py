# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('setup_wizard', '0001_initial'),
    ]

    operations = [
        migrations.AddField(
            model_name='setupwizardconfigmodel',
            name='restore_backup_target',
            field=models.JSONField(blank=True, default=list),
        ),
    ]
