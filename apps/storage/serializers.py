"""OpenAPI serializers for storage-service views (schema only — views return dicts)."""

from __future__ import annotations

from rest_framework import serializers

from apps.authapi.mcp_fields import McpSecretCharField, McpSensitiveCharField

from .connector_services import CONNECTOR_PROVIDER_CHOICES
from .models import BucketKind, StorageAccessGrant

_PROVIDER_HELP = 'External storage provider for this mount.'


class ErrorSerializer(serializers.Serializer):
    statusCode = serializers.CharField(
        help_text='HTTP status as a string (mirrors the response status code).',
    )
    error = serializers.CharField(
        help_text='Stable machine code (for example `not_found`, `forbidden`, `quota_exceeded`).',
    )
    message = serializers.CharField(
        help_text='Human-readable detail. Prefer `error` for branching logic.',
    )
    request_id = serializers.CharField(
        required=False,
        help_text='Echo of the `X-Request-ID` header when present.',
    )


class HealthSerializer(serializers.Serializer):
    status = serializers.CharField()
    version = serializers.CharField()
    storage_backend = serializers.CharField(required=False)
    identity_jwks_source = serializers.CharField(required=False)
    identity_jwks_url = serializers.CharField(required=False, allow_null=True)


class BucketAccessSerializer(serializers.Serializer):
    writers = serializers.CharField()
    can_write = serializers.BooleanField()


class ConnectorBucketCredentialField(McpSecretCharField):
    """Write-only OAuth or API credential for an external connector (never returned on GET)."""

    def __init__(self, **kwargs):
        kwargs.setdefault('required', False)
        kwargs.setdefault('allow_blank', True)
        kwargs.setdefault('write_only', True)
        super().__init__(**kwargs)


class ConnectorBucketApiSerializer(serializers.Serializer):
    """Connector bucket row for REST (no raw credential fields)."""

    id = serializers.CharField()
    name = serializers.CharField()
    company_id = serializers.IntegerField()
    kind = serializers.ChoiceField(choices=BucketKind.choices)
    connector_provider = serializers.CharField(allow_null=True)
    connector_settings = serializers.DictField()
    credential_configured = serializers.BooleanField()
    credential_hint = serializers.CharField(required=False)
    connector_last_refresh_at = serializers.CharField(allow_null=True)
    connector_last_test_at = serializers.CharField(allow_null=True)
    connector_retry_after = serializers.CharField(allow_null=True)
    connector_credential_updated_at = serializers.CharField(allow_null=True)
    connector_configuration_status = serializers.CharField(
        help_text='configured, disconnected, unsupported, adapter_unavailable, or configuration_invalid (local checks only; not live provider status).',
    )
    has_connector_issue = serializers.BooleanField()
    connector_last_issue_code = serializers.CharField(
        required=False,
        help_text='Stable machine code when a check recorded an issue (no raw provider text).',
    )


class ConnectorBucketCreateSerializer(serializers.Serializer):
    name = serializers.CharField(
        help_text='Unique slug for this connector mount within the company (not `company`).',
    )
    connector_provider = serializers.ChoiceField(
        choices=CONNECTOR_PROVIDER_CHOICES,
        help_text=_PROVIDER_HELP,
    )
    connector_settings = serializers.DictField(required=False)
    credential = ConnectorBucketCredentialField(
        required=False,
        help_text='OAuth refresh token or API secret. Stored encrypted; omitted from every read.',
    )


class ConnectorBucketUpdateSerializer(serializers.Serializer):
    connector_provider = serializers.ChoiceField(
        choices=CONNECTOR_PROVIDER_CHOICES,
        required=False,
        help_text=_PROVIDER_HELP,
    )
    connector_settings = serializers.DictField(required=False)
    merge_settings = serializers.BooleanField(
        required=False,
        default=True,
        help_text='When true (default), body `connector_settings` merge into existing settings.',
    )
    credential = ConnectorBucketCredentialField(
        required=False,
        allow_null=True,
        help_text='Set a new credential, or null to clear.',
    )


class BucketSerializer(serializers.Serializer):
    id = serializers.CharField()
    name = serializers.CharField()
    display_name = serializers.CharField()
    kind = serializers.ChoiceField(choices=BucketKind.choices)
    owner = serializers.CharField(allow_null=True)
    public = serializers.BooleanField()
    file_size_limit = serializers.IntegerField(allow_null=True)
    allowed_mime_types = serializers.ListField(child=serializers.CharField(), allow_null=True)
    connector_provider = serializers.CharField(allow_null=True)
    access = BucketAccessSerializer()
    created_at = serializers.CharField()
    updated_at = serializers.CharField()


class ObjectMetadataSerializer(serializers.Serializer):
    eTag = serializers.CharField(allow_null=True)
    size = serializers.IntegerField()
    mimetype = serializers.CharField()
    cacheControl = serializers.CharField()
    lastModified = serializers.CharField()
    contentLength = serializers.IntegerField()
    httpStatusCode = serializers.IntegerField()


class ObjectSerializer(serializers.Serializer):
    id = serializers.CharField(allow_null=True)
    folder_id = serializers.CharField(required=False, allow_null=True)
    name = serializers.CharField()
    bucket_id = serializers.CharField()
    owner = serializers.CharField(allow_null=True)
    created_at = serializers.CharField(allow_null=True)
    updated_at = serializers.CharField(allow_null=True)
    last_accessed_at = serializers.CharField(allow_null=True)
    metadata = ObjectMetadataSerializer(allow_null=True)
    access = serializers.DictField(required=False)


class ObjectUploadResponseSerializer(serializers.Serializer):
    Id = serializers.CharField()
    Key = serializers.CharField()


class ObjectUploadJsonSerializer(serializers.Serializer):
    """JSON body for MCP uploads. REST may still send raw bytes."""

    content_base64 = serializers.CharField(
        allow_blank=True,
        help_text='File bytes as standard base64 (padding required). MCP object upload and replace use this field.',
    )
    content_type = serializers.CharField(
        required=False,
        allow_blank=True,
        help_text='MIME type stored on the object. Defaults to application/octet-stream.',
    )


class ObjectListSortSerializer(serializers.Serializer):
    column = serializers.ChoiceField(
        choices=(('name', 'Name'), ('updated_at', 'Updated at'), ('created_at', 'Created at')),
        required=False,
        help_text='Sort column: name, updated_at, or created_at.',
    )
    order = serializers.ChoiceField(
        choices=(('asc', 'Ascending'), ('desc', 'Descending')),
        required=False,
        help_text='Sort direction: asc or desc.',
    )


class ObjectListRequestSerializer(serializers.Serializer):
    prefix = serializers.CharField(
        required=False,
        allow_blank=True,
        help_text='Folder prefix to list (empty for bucket root).',
    )
    limit = serializers.IntegerField(required=False, help_text='Max rows to return (default 100).')
    offset = serializers.IntegerField(required=False, help_text='Skip this many rows before returning results.')
    search = serializers.CharField(required=False, allow_blank=True, help_text='Case-insensitive name filter.')
    sortBy = ObjectListSortSerializer(
        required=False,
        help_text='Sort the page. Default is name ascending.',
    )


class ObjectByIdSerializer(serializers.Serializer):
    id = serializers.CharField()
    bucket = serializers.CharField()
    path = serializers.CharField()
    name = serializers.CharField()
    type = serializers.ChoiceField(choices=('file', 'folder'))


class PrefixSummarySerializer(serializers.Serializer):
    prefix = serializers.CharField()
    object_count = serializers.IntegerField()
    file_count = serializers.IntegerField()
    placeholder_count = serializers.IntegerField()
    total_bytes = serializers.IntegerField()


class PrefixRenameRequestSerializer(serializers.Serializer):
    prefix = serializers.CharField(required=False, help_text='Source folder path. Alias of from and source.')
    source = serializers.CharField(required=False, help_text='Source folder path. Alias of from and prefix.')
    destination = serializers.CharField(required=False, help_text='Destination folder path. Alias of to.')
    to = serializers.CharField(required=False, help_text='Destination folder path. Alias of destination.')

    def get_fields(self):
        fields = super().get_fields()
        # JSON key matches the handler (`from` or `source`).
        fields['from'] = serializers.CharField(
            required=False,
            help_text='Source folder path. Alias of source and prefix.',
        )
        return fields


class PrefixRenameResponseSerializer(serializers.Serializer):
    moved = serializers.IntegerField()
    grants_updated = serializers.IntegerField()
    to = serializers.CharField()


class PrefixDeleteRequestSerializer(serializers.Serializer):
    prefix = serializers.CharField(help_text='Folder prefix to delete. An empty prefix is refused.')


class PrefixDeleteResponseSerializer(serializers.Serializer):
    prefix = serializers.CharField()
    deleted = serializers.ListField(child=serializers.CharField())
    count = serializers.IntegerField()


class DeletedNameSerializer(serializers.Serializer):
    name = serializers.CharField()


class ObjectDeleteManyRequestSerializer(serializers.Serializer):
    prefixes = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text='Object paths to delete. Alias of paths.',
    )
    paths = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text='Object paths to delete. Alias of prefixes.',
    )


class ObjectMoveRequestSerializer(serializers.Serializer):
    sourceKey = serializers.CharField(
        required=False,
        help_text='Source as bucket/path, such as company/notes/a.txt.',
    )
    destinationKey = serializers.CharField(
        required=False,
        help_text='Destination as bucket/path.',
    )
    to = serializers.CharField(required=False, help_text='Destination as bucket/path. Alias of destinationKey.')

    def get_fields(self):
        fields = super().get_fields()
        fields['from'] = serializers.CharField(
            required=False,
            help_text='Source as bucket/path. Alias of sourceKey.',
        )
        return fields


class ObjectMoveResponseSerializer(serializers.Serializer):
    message = serializers.CharField()


class ObjectCopyResponseSerializer(serializers.Serializer):
    message = serializers.CharField()
    Key = serializers.CharField()


class SignRequestSerializer(serializers.Serializer):
    path = serializers.CharField(
        required=False,
        help_text='Object path when the URL does not include object_path.',
    )
    expiresIn = serializers.IntegerField(required=False, help_text='Lifetime in seconds (Supabase-style).')
    expires_in = serializers.IntegerField(required=False, help_text='Alias for `expiresIn`.')


class SignedUrlSerializer(serializers.Serializer):
    signedURL = McpSensitiveCharField()
    signedUrl = McpSensitiveCharField()


class QuotaBytesSerializer(serializers.Serializer):
    max_bytes = serializers.IntegerField(allow_null=True)
    used_bytes = serializers.IntegerField()
    remaining_bytes = serializers.IntegerField(allow_null=True)
    user_id = serializers.IntegerField(required=False)


class QuotaSerializer(serializers.Serializer):
    company_id = serializers.IntegerField()
    company = QuotaBytesSerializer()
    user = QuotaBytesSerializer()
    by_app = serializers.ListField(child=serializers.DictField(), required=False)


class CompanyQuotaUpdateSerializer(serializers.Serializer):
    max_bytes = serializers.IntegerField(required=False)
    max_bytes_per_user = serializers.IntegerField(required=False, allow_null=True)


class CompanyQuotaSerializer(serializers.Serializer):
    company_id = serializers.IntegerField()
    max_bytes = serializers.IntegerField()
    used_bytes = serializers.IntegerField()
    max_bytes_per_user = serializers.IntegerField(allow_null=True)


class UserQuotaUpdateSerializer(serializers.Serializer):
    max_bytes = serializers.IntegerField()


class UserQuotaSerializer(serializers.Serializer):
    company_id = serializers.IntegerField()
    user_id = serializers.IntegerField()
    max_bytes = serializers.IntegerField()
    used_bytes = serializers.IntegerField()


class AccessGrantSerializer(serializers.Serializer):
    id = serializers.CharField()
    company_id = serializers.IntegerField()
    bucket = serializers.CharField(allow_null=True)
    subject_type = serializers.ChoiceField(choices=StorageAccessGrant.SubjectType.choices)
    subject_id = serializers.CharField()
    resource_type = serializers.ChoiceField(choices=StorageAccessGrant.ResourceType.choices)
    resource_id = serializers.CharField()
    permission = serializers.ChoiceField(choices=StorageAccessGrant.Permission.choices)
    effect = serializers.ChoiceField(choices=StorageAccessGrant.Effect.choices)
    created_by_id = serializers.IntegerField(allow_null=True)
    created_at = serializers.CharField()
    updated_at = serializers.CharField()
    expires_at = serializers.CharField(allow_null=True)
    notes = serializers.CharField()


class AccessGrantCreateSerializer(serializers.Serializer):
    subject_type = serializers.ChoiceField(
        choices=StorageAccessGrant.SubjectType.choices,
        help_text='Who the grant applies to: user or company. group is rejected.',
    )
    subject_id = serializers.CharField()
    resource_type = serializers.ChoiceField(
        choices=StorageAccessGrant.ResourceType.choices,
        help_text='What the grant covers: bucket, folder, or object.',
    )
    resource_id = serializers.CharField()
    bucket = serializers.CharField(required=False)
    permission = serializers.ChoiceField(
        choices=StorageAccessGrant.Permission.choices,
        required=False,
        help_text='Access level: read, write, or admin.',
    )
    effect = serializers.ChoiceField(
        choices=StorageAccessGrant.Effect.choices,
        required=False,
        help_text='allow grants access. deny blocks it.',
    )
    expires_at = serializers.CharField(required=False, allow_null=True)
    notes = serializers.CharField(required=False, allow_blank=True)


class AccessGrantEffectiveSerializer(serializers.Serializer):
    grants = AccessGrantSerializer(many=True)
    private_ancestor = serializers.CharField(allow_null=True)


class ShareLinkSerializer(serializers.Serializer):
    id = serializers.CharField()
    object_id = serializers.CharField()
    bucket = serializers.CharField()
    path = serializers.CharField()
    company_id = serializers.IntegerField()
    created_by_id = serializers.IntegerField()
    expires_at = serializers.CharField(allow_null=True)
    max_downloads = serializers.IntegerField(allow_null=True)
    download_count = serializers.IntegerField()
    revoked_at = serializers.CharField(allow_null=True)
    created_at = serializers.CharField()
    notes = serializers.CharField()
    active = serializers.BooleanField()
    path_url = McpSecretCharField()
    token = McpSecretCharField(required=False)


class ShareLinkCreateSerializer(serializers.Serializer):
    expires_at = serializers.CharField(required=False, allow_null=True)
    expiresAt = serializers.CharField(required=False, allow_null=True)
    max_downloads = serializers.IntegerField(required=False, allow_null=True)
    maxDownloads = serializers.IntegerField(required=False, allow_null=True)
    notes = serializers.CharField(required=False, allow_blank=True)
