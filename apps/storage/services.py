"""Core object/bucket operations shared by REST and WebDAV."""

from __future__ import annotations

import hashlib
import logging
import os
import tempfile
import uuid
from collections.abc import Callable
from typing import BinaryIO

from django.conf import settings
from django.core.files.base import ContentFile, File
from django.core.files.storage import default_storage
from django.db import transaction
from django.utils import timezone

from . import write_guard
from .access import access_summary, path_access_summary
from .backends import build_storage_key, delete_storage_key, is_s3_backend
from .mime import mime_allowed, normalize_mime_type, safe_object_path
from .models import (
    Bucket,
    FOLDER_PLACEHOLDER_NAME,
    StorageAccessGrant,
    StorageObject,
    folder_placeholder_path,
)
from .quotas import QuotaExceeded, assert_can_store, apply_usage_delta
from .signals import storage_object_deleted, storage_object_uploaded

logger = logging.getLogger(__name__)


class StorageError(Exception):
    def __init__(self, message: str, *, status: int = 400, code: str = 'storage_error'):
        super().__init__(message)
        self.status = status
        self.code = code


def _save_blob(storage_key: str, data: bytes | File) -> None:
    """Write ``data`` (bytes, or a file that is streamed) at ``storage_key``, replacing any previous bytes.

    Django's filesystem backend refuses to overwrite (``allow_overwrite`` defaults
    off) and stores the new bytes under a different name. Callers keep the original
    key, so a replace must delete first.
    """
    try:
        if default_storage.exists(storage_key):
            default_storage.delete(storage_key)
        default_storage.save(storage_key, data if isinstance(data, File) else ContentFile(data))
    except Exception as exc:
        raise _blob_write_error(exc) from exc


def _blob_write_error(exc: BaseException) -> StorageError:
    code = ''
    response = getattr(exc, 'response', None)
    if isinstance(response, dict):
        code = str((response.get('Error') or {}).get('Code') or '')
    if is_s3_backend() and code in {'NoSuchBucket', '404'}:
        bucket = getattr(settings, 'AWS_STORAGE_BUCKET_NAME', '') or '(unset)'
        endpoint = getattr(settings, 'AWS_S3_ENDPOINT_URL', None) or 'AWS default'
        return StorageError(
            f'S3 bucket {bucket!r} was not found at {endpoint}. '
            'Use a scheme+host endpoint with no path (OVH: '
            'https://s3.eu-west-par.io.cloud.ovh.net), set AWS_S3_REGION_NAME to '
            'the bucket region (not us-east-1 unless it really is), and create '
            'the bucket if it does not exist.',
            status=502,
            code='s3_bucket_missing',
        )
    if is_s3_backend():
        detail = code or str(exc) or exc.__class__.__name__
        return StorageError(f'S3 upload failed: {detail}', status=502, code='s3_error')
    return StorageError('Failed to write object to storage.', status=500, code='storage_write_failed')


def require_company_id(principal) -> int:
    company_id = getattr(principal, 'company_id', None)
    if company_id is None:
        raise StorageError('JWT is missing company_id.', status=403, code='missing_company')
    return int(company_id)


def get_bucket_for_company(company_id: int, name: str) -> Bucket:
    """Internal lookup by company + name (no ACL). Prefer get_accessible_bucket in request paths."""
    try:
        bucket = Bucket.objects.get(company_id=company_id, name=name)
    except Bucket.DoesNotExist as exc:
        raise StorageError('Bucket not found', status=404, code='bucket_not_found') from exc
    from .models import BucketKind

    if bucket.kind == BucketKind.APP:
        raise StorageError('Bucket not found', status=404, code='bucket_not_found')
    return bucket


def serialize_bucket(bucket: Bucket, *, principal=None) -> dict:
    from .access import access_summary, can_access_bucket, display_name_for_bucket
    from .connector_services import serialize_connector_bucket_api
    from .models import BucketKind

    access = access_summary(bucket)
    can_write = bool(principal and can_access_bucket(principal, bucket, write=True))
    payload = {
        'id': bucket.name,
        'name': bucket.name,
        'display_name': display_name_for_bucket(bucket),
        'kind': bucket.kind,
        'owner': str(bucket.owner_id) if bucket.owner_id else None,
        'public': False,
        'file_size_limit': bucket.file_size_limit,
        'allowed_mime_types': bucket.allowed_mime_types or None,
        'connector_provider': bucket.connector_provider or None,
        'access': {
            **access,
            'can_write': can_write if principal is not None else access['writers'] != 'none',
        },
        'created_at': bucket.created_at.isoformat().replace('+00:00', 'Z'),
        'updated_at': bucket.updated_at.isoformat().replace('+00:00', 'Z'),
    }
    if bucket.kind == BucketKind.CONNECTOR:
        meta = serialize_connector_bucket_api(bucket, include_secret_hint=True, include_provider_details=False)
        payload.update(
            {
                'credential_configured': meta['credential_configured'],
                'connector_last_refresh_at': meta['connector_last_refresh_at'],
                'connector_last_test_at': meta['connector_last_test_at'],
                'connector_retry_after': meta['connector_retry_after'],
                'connector_credential_updated_at': meta['connector_credential_updated_at'],
                'connector_configuration_status': meta['connector_configuration_status'],
                'has_connector_issue': meta['has_connector_issue'],
                'connector_settings': {},
            }
        )
    return payload


def serialize_object(
    obj: StorageObject,
    *,
    include_folder_placeholder: bool = False,
    access: dict | None = None,
    grants=None,
) -> dict:
    payload = {
        'id': str(obj.id),
        'name': obj.basename if include_folder_placeholder else obj.name,
        'bucket_id': obj.bucket.name,
        'owner': str(obj.owner_id) if obj.owner_id else None,
        'created_at': obj.created_at.isoformat().replace('+00:00', 'Z'),
        'updated_at': obj.updated_at.isoformat().replace('+00:00', 'Z'),
        'last_accessed_at': (
            obj.last_accessed_at.isoformat().replace('+00:00', 'Z') if obj.last_accessed_at else None
        ),
        'metadata': {
            'eTag': f'"{obj.etag}"' if obj.etag else None,
            'size': obj.size,
            'mimetype': obj.mime_type,
            'cacheControl': (obj.metadata or {}).get('cacheControl', 'max-age=3600'),
            'lastModified': obj.updated_at.isoformat().replace('+00:00', 'Z'),
            'contentLength': obj.size,
            'httpStatusCode': 200,
            **{k: v for k, v in (obj.metadata or {}).items() if k not in {'cacheControl'}},
        },
    }
    if access is not None:
        payload['access'] = access
    else:
        payload['access'] = path_access_summary(
            obj.bucket,
            path=obj.name,
            object_id=str(obj.id),
            grants=grants,
        )
    return payload


def list_objects(
    bucket: Bucket,
    *,
    prefix: str = '',
    limit: int = 100,
    offset: int = 0,
    search: str = '',
    sort_column: str = 'name',
    sort_order: str = 'asc',
    principal=None,
) -> list[dict]:
    """
    Supabase-compatible listing with folder placeholders.

    Returns files under ``prefix`` (non-recursive) plus synthetic folder entries
    (``id: null``) for immediate child directories.

    When ``principal`` is provided, entries the principal cannot read are omitted.
    """
    from .access import active_grants_for_company, can_access_path

    prefix = (prefix or '').strip('/')
    if prefix:
        prefix = prefix + '/'

    qs = StorageObject.objects.filter(bucket=bucket, name__startswith=prefix)
    if search:
        qs = qs.filter(name__icontains=search)

    files: list[StorageObject] = []
    folders: set[str] = set()
    folder_ids: dict[str, str] = {}

    for obj in qs.iterator(chunk_size=500):
        if principal is not None and not can_access_path(
            principal, bucket, obj.name, object_id=str(obj.id)
        ):
            continue
        rest = obj.name[len(prefix) :]
        if not rest:
            continue
        if '/' in rest:
            folder_name, remainder = rest.split('/', 1)
            folders.add(folder_name)
            if remainder == FOLDER_PLACEHOLDER_NAME:
                folder_ids[folder_name] = str(obj.id)
        else:
            files.append(obj)

    sort_column = sort_column if sort_column in {'name', 'updated_at', 'created_at'} else 'name'
    reverse = sort_order.lower() == 'desc'

    # One grant fetch for the whole listing — path_access_summary filters in memory.
    grants = active_grants_for_company(int(bucket.company_id))

    folder_entries = [
        {
            'id': None,
            'folder_id': folder_ids.get(name),
            'name': name,
            'bucket_id': bucket.name,
            'owner': None,
            'created_at': None,
            'updated_at': None,
            'last_accessed_at': None,
            'metadata': None,
            'access': path_access_summary(
                bucket,
                path=f'{prefix}{name}'.strip('/'),
                grants=grants,
            ),
        }
        for name in folders
    ]

    file_entries = [
        serialize_object(o, include_folder_placeholder=True, grants=grants) for o in files
    ]

    def sort_key(item):
        if sort_column == 'name':
            return (item.get('name') or '').lower()
        return item.get(sort_column) or ''

    folder_entries.sort(key=sort_key, reverse=reverse)
    file_entries.sort(key=sort_key, reverse=reverse)
    combined = folder_entries + file_entries
    return combined[offset : offset + limit]


# One chunk in memory while hashing or copying an upload. The object itself
# is not buffered up to MAX_UPLOAD_BYTES.
_UPLOAD_CHUNK_BYTES = 1024 * 1024
# Multipart bodies include boundaries and fields around the file. A request
# may declare this many extra bytes and still be read.
_MULTIPART_CONTENT_LENGTH_SLACK = 1024 * 1024


def upload_limit_bytes(bucket: Bucket) -> int:
    """Smaller of the bucket file size limit and ``MAX_UPLOAD_BYTES``."""
    limit = bucket.file_size_limit or settings.MAX_UPLOAD_BYTES
    return min(int(limit), int(settings.MAX_UPLOAD_BYTES))


def declared_content_length(request) -> int | None:
    """HTTP ``Content-Length`` when it is a non-negative integer, else None."""
    if request is None:
        return None
    raw = None
    meta = getattr(request, 'META', None)
    if isinstance(meta, dict):
        raw = meta.get('CONTENT_LENGTH')
    if raw in (None, ''):
        headers = getattr(request, 'headers', None)
        if headers is not None:
            raw = headers.get('Content-Length')
    if raw in (None, ''):
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    if value < 0:
        return None
    return value


def content_length_exceeds_limit(
    declared: int | None,
    max_bytes: int,
    *,
    content_type: str | None,
) -> bool:
    """True when ``Content-Length`` is already over the cap, before the body is read.

    Multipart requests may be up to 1 MiB over the file cap so form framing
    does not reject a file that is itself within the limit.
    """
    if declared is None:
        return False
    media = (content_type or '').split(';', 1)[0].strip().lower()
    if media.startswith('multipart/'):
        return declared > max_bytes + _MULTIPART_CONTENT_LENGTH_SLACK
    return declared > max_bytes


def _too_large(max_bytes: int) -> StorageError:
    return StorageError(
        f'Upload exceeds maximum size of {max_bytes} bytes.',
        status=413,
        code='payload_too_large',
    )


def _request_content_type(request) -> str:
    if request is None:
        return ''
    content_type = getattr(request, 'content_type', None)
    if content_type:
        return str(content_type)
    meta = getattr(request, 'META', None) or {}
    return str(meta.get('CONTENT_TYPE') or '')


def _remaining_length(fileobj) -> int | None:
    """Byte length from the current position when ``fileobj`` can seek, else None."""
    tell = getattr(fileobj, 'tell', None)
    seek = getattr(fileobj, 'seek', None)
    if not callable(tell) or not callable(seek):
        return None
    try:
        pos = tell()
        seek(0, os.SEEK_END)
        end = tell()
        seek(pos)
    except Exception:
        return None
    if not isinstance(pos, int) or not isinstance(end, int) or end < pos:
        return None
    return end - pos


def _hash_limited(fileobj: BinaryIO, max_bytes: int) -> tuple[str, int]:
    """Hash and count ``fileobj`` in chunks. Stop once the cap is passed."""
    digest = hashlib.md5(usedforsecurity=False)
    total = 0
    while total <= max_bytes:
        chunk = fileobj.read(min(_UPLOAD_CHUNK_BYTES, max_bytes + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise _too_large(max_bytes)
        digest.update(chunk)
    return digest.hexdigest(), total


def _copy_limited(fileobj: BinaryIO, dest, max_bytes: int) -> tuple[str, int]:
    """Copy ``fileobj`` to ``dest`` in chunks, hashing as we go."""
    digest = hashlib.md5(usedforsecurity=False)
    total = 0
    while total <= max_bytes:
        chunk = fileobj.read(min(_UPLOAD_CHUNK_BYTES, max_bytes + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise _too_large(max_bytes)
        digest.update(chunk)
        dest.write(chunk)
    return digest.hexdigest(), total


def _as_django_file(fileobj) -> File:
    if isinstance(fileobj, File):
        return fileobj
    return File(fileobj)


class _HashingFile(File):
    """Hash and count the bytes the storage backend actually reads from the source.

    ``seek(start)`` restarts the hash, so a retried read is counted once. Any other seek
    marks the hash unusable, and the caller then skips the comparison.
    """

    def __init__(self, file, *, start: int = 0):
        super().__init__(file)
        self._start = start
        self._digest = hashlib.md5(usedforsecurity=False)
        self.bytes_read = 0
        self.hash_valid = True

    def read(self, size=-1):
        chunk = self.file.read(size)
        if chunk:
            self._digest.update(chunk)
            self.bytes_read += len(chunk)
        return chunk

    def seek(self, offset, whence=os.SEEK_SET):
        # Django's File.chunks() rewinds with seek(0). The upload starts at ``_start``.
        if whence == os.SEEK_SET and offset == 0:
            offset = self._start
        position = self.file.seek(offset, whence)
        if whence == os.SEEK_SET and offset == self._start:
            self._digest = hashlib.md5(usedforsecurity=False)
            self.bytes_read = 0
        elif not (whence == os.SEEK_END or offset == self.bytes_read + self._start):
            self.hash_valid = False
        return position

    def hexdigest(self) -> str:
        return self._digest.hexdigest()


def _save_stream(storage_key: str, fileobj, *, start: int = 0) -> tuple[str, str, int | None]:
    """Stream ``fileobj`` to a new blob.

    Returns ``(saved_key, md5 of the bytes the backend read, byte count)``. The hash and
    count are ``''`` and ``None`` when the backend read the source in a way that cannot be
    compared. The key must not exist yet: a replace writes a new key and removes the old
    blob afterwards.
    """
    django_file = _HashingFile(fileobj, start=start)
    try:
        try:
            django_file.seek(start)
        except Exception:
            pass
        saved = default_storage.save(storage_key, django_file)
    except StorageError:
        raise
    except Exception as exc:
        raise _blob_write_error(exc) from exc
    if not django_file.hash_valid:
        return saved, '', None
    return saved, django_file.hexdigest(), django_file.bytes_read


def _delete_blob_quietly(key: str | None) -> None:
    """Remove a blob after a failed write. A failure here must not hide the original error."""
    if not key:
        return
    try:
        delete_storage_key(key)
    except Exception:
        logger.warning('Could not remove an orphaned blob', exc_info=True)


def _open_capped_upload(
    fileobj: BinaryIO | File,
    max_bytes: int,
    *,
    request=None,
) -> tuple[str, int, BinaryIO, Callable[[], None] | None]:
    """Return ``(etag, size, source, close)`` without holding the object in memory.

    A declared ``Content-Length`` over the cap is rejected before ``fileobj`` is
    read, unless the file is seekable and its own length is within the cap
    (multipart framing, or a body that was already decoded).
    """
    remaining = _remaining_length(fileobj)
    if remaining is None:
        if content_length_exceeds_limit(
            declared_content_length(request),
            max_bytes,
            content_type=_request_content_type(request),
        ):
            raise _too_large(max_bytes)
        tmp = tempfile.TemporaryFile()
        try:
            etag, size = _copy_limited(fileobj, tmp, max_bytes)
        except Exception:
            tmp.close()
            raise
        tmp.seek(0)
        return etag, size, tmp, tmp.close

    if remaining > max_bytes:
        raise _too_large(max_bytes)
    pos = fileobj.tell()
    etag, size = _hash_limited(fileobj, max_bytes)
    fileobj.seek(pos)
    return etag, size, fileobj, None


def _assert_path_not_inside_file(bucket: Bucket, object_name: str) -> None:
    """Reject a path that uses an existing file as a directory prefix."""
    parts = object_name.split('/')
    if len(parts) < 2:
        return
    ancestors = ['/'.join(parts[:i]) for i in range(1, len(parts))]
    if StorageObject.objects.filter(bucket=bucket, name__in=ancestors).exists():
        raise StorageError(
            'A file already exists at a parent of this path.',
            status=409,
            code='invalid_destination',
        )


def _assert_path_not_shadowing_folder(bucket: Bucket, object_name: str) -> None:
    if StorageObject.objects.filter(bucket=bucket, name__startswith=object_name + '/').exists():
        raise StorageError(
            'A folder already exists at this path.',
            status=409,
            code='invalid_destination',
        )


def _anchor_snapshot(bucket: Bucket, object_name: str):
    """Id and name of the folder a new upload should follow if that folder is renamed.

    A folder marker is enough. Without one, every object under the parent is a witness:
    a folder rename moves all of them by the same prefix.
    """
    if '/' not in object_name:
        return None
    parent = object_name.rsplit('/', 1)[0]
    marker_name = folder_placeholder_path(parent)
    marker = StorageObject.objects.filter(bucket=bucket, name=marker_name).only('id', 'name').first()
    if marker is not None:
        return ('marker', parent, [(marker.id, marker.name)])
    rows = list(objects_under_prefix(bucket, parent).values_list('id', 'name'))
    if not rows:
        return None
    return ('all', parent, rows)


def _retarget_upload_path(bucket: Bucket, object_name: str, anchor) -> str:
    """Return ``object_name`` under the folder's path now, when that folder was renamed."""
    if not anchor:
        return object_name
    kind, parent, rows = anchor
    suffix = object_name[len(parent) :]
    new_parents: list[str] = []
    for object_id, old_name in rows:
        row = StorageObject.objects.filter(pk=object_id, bucket=bucket).only('name').first()
        if row is None or row.name == old_name:
            return object_name
        if kind == 'marker':
            if not (
                row.name == FOLDER_PLACEHOLDER_NAME
                or row.name.endswith(f'/{FOLDER_PLACEHOLDER_NAME}')
            ):
                return object_name
            new_parent = folder_path_from_placeholder(row.name)
        else:
            rest = old_name[len(parent) :]
            if rest:
                if not row.name.endswith(rest):
                    return object_name
                new_parent = row.name[: -len(rest)].rstrip('/')
            else:
                new_parent = row.name
        new_parents.append(new_parent)
    if len(set(new_parents)) != 1:
        return object_name
    new_parent = new_parents[0]
    if not new_parent:
        return suffix.lstrip('/')
    return f'{new_parent}{suffix}'


def _snapshot_upload(bucket: Bucket, object_name: str):
    """Lock the company, then return ``(existing_id, anchor)`` for this path."""
    lock_company_buckets(bucket.company_id)
    existing = StorageObject.objects.filter(bucket=bucket, name=object_name).only('id').first()
    if existing is not None:
        return existing.id, None
    return None, _anchor_snapshot(bucket, object_name)


def _abandon_new_object(object_id, key: str | None) -> None:
    """Drop a row created for an upload whose blob never landed. Grants cascade."""
    try:
        with transaction.atomic():
            row = StorageObject.objects.select_for_update().filter(pk=object_id).first()
            if row is not None:
                company_id = row.company_id
                owner_id = row.owner_id
                size = row.size
                row.delete()
                apply_usage_delta(company_id=company_id, user_id=owner_id, delta=-size)
    finally:
        _delete_blob_quietly(key)


def upload_object(
    *,
    bucket: Bucket,
    path: str,
    fileobj: BinaryIO | File,
    owner_id: int | None,
    content_type: str | None = None,
    upsert: bool = False,
    metadata: dict | None = None,
    cache_control: str | None = None,
    request=None,
) -> StorageObject:
    object_name = safe_object_path(path)
    mime = normalize_mime_type(content_type, object_name)

    if not mime_allowed(mime, bucket.allowed_mime_types):
        raise StorageError(
            f'MIME type {mime!r} is not allowed for this bucket.',
            status=415,
            code='invalid_mime_type',
        )

    _assert_path_not_inside_file(bucket, object_name)
    _assert_path_not_shadowing_folder(bucket, object_name)

    pre = StorageObject.objects.filter(bucket=bucket, name=object_name).only('id').first()
    if pre is not None and not upsert:
        raise StorageError('The resource already exists', status=400, code='resource_already_exists')

    if pre is None and owner_id is not None and int(owner_id) <= 0:
        from .access import default_private_would_apply, raise_ownerless_private

        # An agent with no creating user cannot own a private file. Refuse before reading the body.
        if default_private_would_apply(
            company_id=bucket.company_id, bucket_name=bucket.name, name=object_name
        ):
            raise_ownerless_private()

    # Remember the object id, or the folder it sits in, before the body is read.
    # A rename can then move that row. The bytes attach to the id, not the old path.
    with transaction.atomic():
        target_id, anchor = _snapshot_upload(bucket, object_name)

    max_bytes = upload_limit_bytes(bucket)
    etag, size, source, close_source = _open_capped_upload(
        fileobj,
        max_bytes,
        request=request,
    )
    meta = dict(metadata or {})
    if cache_control:
        meta['cacheControl'] = cache_control
    try:
        source_start = int(source.tell())
    except Exception:
        source_start = 0

    saved_key: str | None = None
    new_row_id = None
    try:
        with transaction.atomic():
            lock_company_buckets(bucket.company_id)
            replace_id = None
            if target_id is not None:
                row = (
                    StorageObject.objects.select_for_update()
                    .filter(pk=target_id, bucket=bucket)
                    .first()
                )
                if row is not None:
                    if not upsert:
                        raise StorageError(
                            'The resource already exists',
                            status=400,
                            code='resource_already_exists',
                        )
                    try:
                        assert_can_store(
                            company_id=bucket.company_id,
                            user_id=owner_id,
                            additional_bytes=size,
                            replacing_bytes=row.size,
                        )
                    except QuotaExceeded as exc:
                        raise StorageError(str(exc), status=413, code=exc.code) from exc
                    replace_id = row.id
            if replace_id is None:
                final_name = _retarget_upload_path(bucket, object_name, anchor)
                _assert_path_not_inside_file(bucket, final_name)
                _assert_path_not_shadowing_folder(bucket, final_name)
                existing = (
                    StorageObject.objects.select_for_update()
                    .filter(bucket=bucket, name=final_name)
                    .first()
                )
                if existing is not None:
                    if not upsert:
                        raise StorageError(
                            'The resource already exists',
                            status=400,
                            code='resource_already_exists',
                        )
                    try:
                        assert_can_store(
                            company_id=bucket.company_id,
                            user_id=owner_id,
                            additional_bytes=size,
                            replacing_bytes=existing.size,
                        )
                    except QuotaExceeded as exc:
                        raise StorageError(str(exc), status=413, code=exc.code) from exc
                    replace_id = existing.id
                else:
                    if owner_id is not None and int(owner_id) <= 0:
                        from .access import default_private_would_apply, raise_ownerless_private

                        if default_private_would_apply(
                            company_id=bucket.company_id,
                            bucket_name=bucket.name,
                            name=final_name,
                        ):
                            raise_ownerless_private()
                    try:
                        assert_can_store(
                            company_id=bucket.company_id,
                            user_id=owner_id,
                            additional_bytes=size,
                            replacing_bytes=0,
                        )
                    except QuotaExceeded as exc:
                        raise StorageError(str(exc), status=413, code=exc.code) from exc
                    created_id = uuid.uuid4()
                    created_key = build_storage_key(
                        company_id=bucket.company_id,
                        bucket_name=bucket.name,
                        object_name=final_name,
                        object_id=created_id,
                    )
                    created = StorageObject.objects.create(
                        id=created_id,
                        bucket=bucket,
                        name=final_name,
                        company_id=bucket.company_id,
                        owner_id=owner_id,
                        size=size,
                        etag=etag,
                        mime_type=mime,
                        metadata=meta,
                        storage_key=created_key,
                    )
                    apply_usage_delta(company_id=bucket.company_id, user_id=owner_id, delta=size)
                    from .access import apply_default_private_on_create

                    apply_default_private_on_create(instance=created, user_id=owner_id)
                    new_row_id = created.id
                    saved_key = created_key

        if new_row_id is not None:
            try:
                written, written_etag, written_size = _save_stream(saved_key, source, start=source_start)
            except BaseException:
                _abandon_new_object(new_row_id, saved_key)
                new_row_id = None
                saved_key = None
                raise
            if written != saved_key:
                StorageObject.objects.filter(pk=new_row_id).update(storage_key=written)
                if written:
                    _delete_blob_quietly(saved_key)
                saved_key = written
            if written_size is not None and (written_size != size or written_etag != etag):
                _abandon_new_object(new_row_id, saved_key)
                new_row_id = None
                saved_key = None
                raise StorageError(
                    'The upload changed while it was being stored. Try again.',
                    status=409,
                    code='upload_changed',
                )
            obj = StorageObject.objects.get(pk=new_row_id)
            storage_object_uploaded.send(
                sender=StorageObject,
                instance=obj,
                created=True,
                request=request,
            )
            new_row_id = None
            saved_key = None
            return obj

        new_key = build_storage_key(
            company_id=bucket.company_id,
            bucket_name=bucket.name,
            object_name=object_name,
            object_id=uuid.uuid4(),
        )
        saved_key, saved_etag, saved_size = _save_stream(new_key, source, start=source_start)
        if saved_size is not None and (saved_size != size or saved_etag != etag):
            _delete_blob_quietly(saved_key)
            saved_key = None
            raise StorageError(
                'The upload changed while it was being stored. Try again.',
                status=409,
                code='upload_changed',
            )
        try:
            with transaction.atomic():
                lock_company_buckets(bucket.company_id)
                row = (
                    StorageObject.objects.select_for_update()
                    .filter(pk=replace_id, bucket=bucket)
                    .first()
                )
                if row is None:
                    raise StorageError('Object not found', status=404, code='object_not_found')
                try:
                    assert_can_store(
                        company_id=bucket.company_id,
                        user_id=owner_id,
                        additional_bytes=size,
                        replacing_bytes=row.size,
                    )
                except QuotaExceeded as exc:
                    raise StorageError(str(exc), status=413, code=exc.code) from exc
                old_key = row.storage_key
                delta = size - row.size
                row.size = size
                row.etag = etag
                row.mime_type = mime
                row.metadata = meta
                row.storage_key = saved_key
                row.version += 1
                row.updated_at = timezone.now()
                if owner_id is not None and owner_id > 0:
                    row.owner_id = owner_id
                row.save(
                    update_fields=[
                        'size',
                        'etag',
                        'mime_type',
                        'metadata',
                        'storage_key',
                        'version',
                        'updated_at',
                        'owner_id',
                    ]
                )
                apply_usage_delta(company_id=bucket.company_id, user_id=owner_id, delta=delta)
                if old_key and old_key != saved_key:
                    key_to_drop = old_key
                    transaction.on_commit(lambda key=key_to_drop: _delete_blob_quietly(key))
                storage_object_uploaded.send(
                    sender=StorageObject,
                    instance=row,
                    created=False,
                    request=request,
                )
            saved_key = None
            return row
        except BaseException:
            _delete_blob_quietly(saved_key)
            saved_key = None
            raise
    finally:
        if close_source is not None:
            close_source()
        if new_row_id is not None:
            _abandon_new_object(new_row_id, saved_key)


def ensure_folder_marker(bucket: Bucket, folder_path: str, *, owner_id: int | None) -> StorageObject:
    """Return the folder placeholder object, creating it if needed (no auto grants)."""
    name = folder_placeholder_path(folder_path)
    _assert_path_not_inside_file(bucket, name)
    existing = StorageObject.objects.filter(bucket=bucket, name=name).first()
    if existing:
        return existing
    object_id = uuid.uuid4()
    storage_key = build_storage_key(
        company_id=bucket.company_id,
        bucket_name=bucket.name,
        object_name=name,
        object_id=object_id,
    )
    _save_blob(storage_key, b'')
    return StorageObject.objects.create(
        id=object_id,
        bucket=bucket,
        name=name,
        company_id=bucket.company_id,
        owner_id=owner_id,
        size=0,
        storage_key=storage_key,
        mime_type='application/octet-stream',
    )


@transaction.atomic
def delete_object(obj: StorageObject, *, request=None) -> None:
    bucket_name = obj.bucket.name
    object_name = obj.name
    company_id = obj.company_id
    owner_id = obj.owner_id
    mime_type = obj.mime_type
    size = obj.size
    key = obj.storage_key
    obj.delete()
    delete_storage_key(key)
    apply_usage_delta(company_id=company_id, user_id=owner_id, delta=-size)
    storage_object_deleted.send(
        sender=StorageObject,
        bucket_name=bucket_name,
        object_name=object_name,
        company_id=company_id,
        owner_id=owner_id,
        mime_type=mime_type,
        size=size,
        request=request,
    )


@transaction.atomic
def delete_paths(
    bucket: Bucket,
    paths: list[str],
    *,
    principal,
    request=None,
) -> list[str]:
    from .access import assert_can_access_path

    to_delete: list[tuple[str, StorageObject]] = []
    for raw in paths:
        try:
            name = safe_object_path(raw)
        except ValueError:
            continue
        obj = StorageObject.objects.filter(bucket=bucket, name=name).first()
        if not obj:
            continue
        assert_can_access_path(
            principal,
            bucket,
            name,
            write=True,
            object_id=str(obj.id),
        )
        to_delete.append((name, obj))

    deleted: list[str] = []
    for name, obj in to_delete:
        delete_object(obj, request=request)
        deleted.append(name)
    return deleted


def resolve_item_by_id(principal, object_id: str) -> dict:
    """Resolve a file or folder from the stable picker id (object UUID)."""
    from .access import assert_can_access_path, display_name_for_bucket

    try:
        uid = uuid.UUID(str(object_id))
    except ValueError as exc:
        raise StorageError('Invalid object id', status=400, code='invalid_id') from exc

    obj = StorageObject.objects.select_related('bucket').filter(id=uid).first()
    if not obj:
        raise StorageError('Object not found', status=404, code='object_not_found')

    company_id = getattr(principal, 'company_id', None)
    if company_id is not None and int(obj.company_id) != int(company_id):
        raise StorageError('Object not found', status=404, code='object_not_found')

    from .models import BucketKind

    if obj.bucket.kind == BucketKind.APP:
        raise StorageError('Object not found', status=404, code='object_not_found')

    assert_can_access_path(
        principal,
        obj.bucket,
        obj.name,
        object_id=str(obj.id),
    )

    name = obj.name
    is_placeholder = name == FOLDER_PLACEHOLDER_NAME or name.endswith(f'/{FOLDER_PLACEHOLDER_NAME}')
    if is_placeholder:
        folder_path = (
            '' if name == FOLDER_PLACEHOLDER_NAME else name[: -(len(FOLDER_PLACEHOLDER_NAME) + 1)]
        )
        folder_name = (
            folder_path.rsplit('/', 1)[-1] if folder_path else display_name_for_bucket(obj.bucket)
        )
        return {
            'id': str(obj.id),
            'bucket': obj.bucket.name,
            'path': folder_path,
            'name': folder_name,
            'type': 'folder',
        }
    return {
        'id': str(obj.id),
        'bucket': obj.bucket.name,
        'path': name,
        'name': obj.basename,
        'type': 'file',
    }


def _prefix_filter(folder_path: str) -> str:
    prefix = (folder_path or '').strip('/')
    if prefix:
        prefix = prefix + '/'
    return prefix


def objects_under_prefix(bucket: Bucket, folder_path: str):
    """All stored objects under a folder path (prefix), including placeholder markers."""
    return StorageObject.objects.filter(bucket=bucket, name__startswith=_prefix_filter(folder_path))


def summarize_prefix(bucket: Bucket, folder_path: str, *, principal=None) -> dict:
    """
    Stats for objects under a folder prefix.

    ``file_count`` excludes empty-folder placeholders so the UI can report how many
    real files will be removed.

    When ``principal`` is provided, objects the principal cannot read are omitted
    (same ACL filtering as ``list_objects``).
    """
    from .access import can_access_path

    qs = objects_under_prefix(bucket, folder_path)
    object_count = 0
    total_bytes = 0
    placeholder_count = 0
    for obj in qs.iterator(chunk_size=500):
        if principal is not None and not can_access_path(
            principal, bucket, obj.name, object_id=str(obj.id)
        ):
            continue
        object_count += 1
        total_bytes += obj.size or 0
        if obj.name == FOLDER_PLACEHOLDER_NAME or obj.name.endswith(f'/{FOLDER_PLACEHOLDER_NAME}'):
            placeholder_count += 1
    file_count = max(0, object_count - placeholder_count)
    return {
        'prefix': (folder_path or '').strip('/'),
        'object_count': object_count,
        'file_count': file_count,
        'placeholder_count': placeholder_count,
        'total_bytes': total_bytes,
    }


@transaction.atomic
def delete_under_prefix(
    bucket: Bucket,
    folder_path: str,
    *,
    principal,
    request=None,
) -> list[str]:
    """Delete every object under a folder prefix (recursive folder delete)."""
    from .access import assert_can_access_path

    objs = list(objects_under_prefix(bucket, folder_path))
    for obj in objs:
        assert_can_access_path(
            principal,
            bucket,
            obj.name,
            write=True,
            object_id=str(obj.id),
        )

    deleted: list[str] = []
    for obj in objs:
        delete_object(obj, request=request)
        deleted.append(obj.name)
    return deleted


@transaction.atomic
def empty_bucket(bucket: Bucket, *, principal, request=None) -> None:
    """Remove every object in a bucket after path-level write ACL checks."""
    from .access import assert_can_access_path

    objs = list(bucket.files.all())
    for obj in objs:
        assert_can_access_path(
            principal,
            bucket,
            obj.name,
            write=True,
            object_id=str(obj.id),
        )
    for obj in objs:
        delete_object(obj, request=request)


def lock_company_buckets(company_id: int) -> None:
    """Serialize visibility-changing writes in one company for the rest of this transaction.

    Moves, copies and renames take this first, so two of them cannot interleave. The agent
    gate holds the same lock while it compares who can read before and after. An upload takes
    it only around the path commit, not while the body is stored, then attaches the bytes to
    the object id so a rename in between cannot leave a row on the old path.

    A person editing grants does not take it. That edit is the access decision itself.
    Deleting a folder marker always asks an agent for approval, and a person deleting one
    decides that themselves.
    """
    list(Bucket.objects.select_for_update().filter(company_id=company_id).order_by('pk').values_list('pk', flat=True))


@transaction.atomic
def rename_folder(
    *,
    bucket: Bucket,
    source_path: str,
    dest_path: str,
    principal,
) -> dict:
    """
    Rename/move a virtual folder by rewriting every object name under the prefix.

    Folder/object grants stay attached via FK; resource_path() follows the new names.
    Write access is checked on every object before any name changes. A denial rolls back.
    """
    src = safe_object_path(source_path).strip('/')
    dst = safe_object_path(dest_path).strip('/')
    if not src or not dst:
        raise StorageError('from and to folder paths are required', status=400, code='invalid_prefix')
    _assert_path_not_inside_file(bucket, dst)
    if src == dst:
        return {'from': src, 'to': dst, 'moved': 0, 'grants_updated': 0}
    if dst.startswith(src + '/'):
        raise StorageError(
            'Cannot rename a folder into itself.',
            status=400,
            code='invalid_destination',
        )

    lock_company_buckets(bucket.company_id)
    objs = list(objects_under_prefix(bucket, src).select_for_update().order_by('name'))
    if not objs:
        raise StorageError('Folder not found', status=404, code='folder_not_found')

    from .access import active_grants_for_company, assert_can_access_path

    # One read of the company's grants, then a write check on every object.
    # A per-object query would blow the agent gate's time budget on a large folder.
    grants = active_grants_for_company(bucket.company_id)
    for obj in objs:
        assert_can_access_path(
            principal,
            bucket,
            obj.name,
            write=True,
            object_id=str(obj.id),
            grants=grants,
        )

    if objects_under_prefix(bucket, dst).exists() or StorageObject.objects.filter(
        bucket=bucket, name=dst
    ).exists():
        raise StorageError(
            'A folder or file already exists at the destination.',
            status=400,
            code='resource_already_exists',
        )

    # Rename deepest paths first so unique name constraints never collide mid-pass.
    objs.sort(key=lambda o: o.name.count('/'), reverse=True)

    moved: list[str] = []
    for obj in objs:
        if not obj.name.startswith(src + '/'):
            continue
        new_name = dst + obj.name[len(src) :]
        if StorageObject.objects.filter(bucket=bucket, name=new_name).exclude(pk=obj.pk).exists():
            raise StorageError(
                'A folder or file already exists at the destination.',
                status=400,
                code='resource_already_exists',
            )
        obj.name = new_name
        obj.updated_at = timezone.now()
        obj.save(update_fields=['name', 'updated_at'])
        moved.append(new_name)

    write_guard.after_write()
    grants_updated = StorageAccessGrant.objects.filter(
        object_id__in=[o.pk for o in objs]
    ).count()
    return {
        'from': src,
        'to': dst,
        'moved': len(moved),
        'grants_updated': grants_updated,
    }


@transaction.atomic
def move_object(
    *,
    bucket: Bucket,
    source_path: str,
    dest_bucket: Bucket,
    dest_path: str,
    request=None,
) -> StorageObject:
    source_name = safe_object_path(source_path)
    dest_name = safe_object_path(dest_path)
    _assert_path_not_inside_file(dest_bucket, dest_name)
    _assert_path_not_shadowing_folder(dest_bucket, dest_name)
    lock_company_buckets(bucket.company_id)
    obj = StorageObject.objects.select_for_update().filter(bucket=bucket, name=source_name).first()
    if not obj:
        raise StorageError('Object not found', status=404, code='object_not_found')
    if StorageObject.objects.filter(bucket=dest_bucket, name=dest_name).exists():
        raise StorageError('Destination already exists', status=400, code='resource_already_exists')

    if bucket.pk == dest_bucket.pk:
        obj.name = dest_name
        obj.updated_at = timezone.now()
        obj.save(update_fields=['name', 'updated_at'])
        write_guard.after_write()
        return obj

    # Cross-bucket: adjust quotas if companies differ (they shouldn't in our tenancy model).
    if bucket.company_id != dest_bucket.company_id:
        raise StorageError('Cannot move across companies.', status=403, code='forbidden')

    obj.bucket = dest_bucket
    obj.name = dest_name
    obj.updated_at = timezone.now()
    obj.save(update_fields=['bucket', 'name', 'updated_at'])
    StorageAccessGrant.objects.filter(object=obj).update(bucket=dest_bucket)
    write_guard.after_write()
    return obj


@transaction.atomic
def copy_object(
    *,
    bucket: Bucket,
    source_path: str,
    dest_bucket: Bucket,
    dest_path: str,
    owner_id: int | None,
    request=None,
) -> StorageObject:
    source_name = safe_object_path(source_path)
    dest_name = safe_object_path(dest_path)
    _assert_path_not_inside_file(dest_bucket, dest_name)
    _assert_path_not_shadowing_folder(dest_bucket, dest_name)
    lock_company_buckets(bucket.company_id)
    src = StorageObject.objects.filter(bucket=bucket, name=source_name).first()
    if not src:
        raise StorageError('Object not found', status=404, code='object_not_found')
    if StorageObject.objects.filter(bucket=dest_bucket, name=dest_name).exists():
        raise StorageError('Destination already exists', status=400, code='resource_already_exists')
    if bucket.company_id != dest_bucket.company_id:
        raise StorageError('Cannot copy across companies.', status=403, code='forbidden')

    try:
        assert_can_store(
            company_id=dest_bucket.company_id,
            user_id=owner_id,
            additional_bytes=src.size,
        )
    except QuotaExceeded as exc:
        raise StorageError(str(exc), status=413, code=exc.code) from exc

    object_id = uuid.uuid4()
    storage_key = build_storage_key(
        company_id=dest_bucket.company_id,
        bucket_name=dest_bucket.name,
        object_name=dest_name,
        object_id=object_id,
    )
    obj = StorageObject.objects.create(
        id=object_id,
        bucket=dest_bucket,
        name=dest_name,
        company_id=dest_bucket.company_id,
        owner_id=owner_id if owner_id is not None else src.owner_id,
        size=src.size,
        etag=src.etag,
        mime_type=src.mime_type,
        metadata=dict(src.metadata or {}),
        storage_key=storage_key,
    )
    apply_usage_delta(company_id=dest_bucket.company_id, user_id=obj.owner_id, delta=src.size)
    from .access import apply_default_private_on_create

    apply_default_private_on_create(
        instance=obj,
        user_id=obj.owner_id,
    )
    # The decision comes before any blob is touched: a refused copy leaves nothing in S3.
    write_guard.after_write({src.pk: obj.pk})
    with default_storage.open(src.storage_key, 'rb') as fh:
        _save_blob(storage_key, fh)
    storage_object_uploaded.send(
        sender=StorageObject,
        instance=obj,
        created=True,
        request=request,
    )
    return obj


def create_bucket(
    *,
    company_id: int,
    name: str,
    public: bool = False,
    file_size_limit: int | None = None,
    allowed_mime_types: list | None = None,
    owner_id: int | None = None,
) -> Bucket:
    """
    Deprecated for API use. Arbitrary bucket creation is disabled.

    Prefer ``ensure_company_bucket`` / ``list_accessible_buckets``.
    """
    raise StorageError(
        'Creating custom buckets is disabled. Use the company bucket with access grants.',
        status=403,
        code='bucket_create_disabled',
    )
