# App buckets and per-company app storage limits.

import django.core.validators
from django.db import migrations, models

import apps.storage.models


class Migration(migrations.Migration):

    dependencies = [
        ('storage', '0008_unowned_agent_files'),
    ]

    operations = [
        migrations.AddField(
            model_name='bucket',
            name='app_id',
            field=models.CharField(
                blank=True,
                help_text='App slug. Null on company and connector buckets.',
                max_length=80,
                null=True,
                validators=[apps.storage.models.validate_app_id],
            ),
        ),
        migrations.AddField(
            model_name='bucket',
            name='app_name',
            field=models.CharField(blank=True, default='', max_length=120),
        ),
        migrations.AlterField(
            model_name='bucket',
            name='kind',
            field=models.CharField(
                choices=[
                    ('company', 'Company'),
                    ('connector', 'External connector'),
                    ('app', 'App'),
                ],
                db_index=True,
                default='company',
                max_length=32,
            ),
        ),
        migrations.AddIndex(
            model_name='bucket',
            index=models.Index(fields=['company_id', 'app_id'], name='storage_buc_company_308394_idx'),
        ),
        migrations.AddConstraint(
            model_name='bucket',
            constraint=models.UniqueConstraint(
                condition=models.Q(('app_id__isnull', False)),
                fields=('company_id', 'app_id'),
                name='storage_bucket_company_app_id_uniq',
            ),
        ),
        migrations.AddField(
            model_name='companyquota',
            name='app_max_document_bytes',
            field=models.PositiveIntegerField(
                default=262144,
                help_text='Max JSON document size in bytes for app storage.',
                validators=[django.core.validators.MinValueValidator(1)],
            ),
        ),
        migrations.AddField(
            model_name='companyquota',
            name='app_max_keys_per_scope',
            field=models.PositiveIntegerField(
                default=100,
                help_text='Max JSON keys in one app scope (company or one user).',
                validators=[django.core.validators.MinValueValidator(1)],
            ),
        ),
        migrations.AddField(
            model_name='companyquota',
            name='app_max_file_bytes',
            field=models.PositiveIntegerField(
                default=26214400,
                help_text='Max file size in bytes for app storage.',
                validators=[django.core.validators.MinValueValidator(1)],
            ),
        ),
        migrations.AddField(
            model_name='companyquota',
            name='app_max_bucket_bytes',
            field=models.BigIntegerField(
                blank=True,
                help_text=(
                    'Optional per-app bucket cap. Null uses '
                    'STORAGE_APP_DEFAULT_BUCKET_CAP_PERCENT of the company quota.'
                ),
                null=True,
                validators=[django.core.validators.MinValueValidator(1)],
            ),
        ),
    ]
