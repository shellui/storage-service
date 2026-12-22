"""Per-app JSON documents and files, isolated from generic storage routes."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from typing import Any, BinaryIO

from django.conf import settings
from django.core.cache import cache
from django.core.files.base import ContentFile, File
from django.core.files.storage import default_storage
from django.db import IntegrityError, transaction
from django.db.models import Q, Sum
from django.utils import timezone
from django.utils.text import slugify

from .backends import build_storage_key, content_etag
from .mime import normalize_mime_type
from .models import APP_ID_RE, Bucket, BucketKind, CompanyQuota, StorageObject
from .quotas import (
    QuotaExceeded,
    apply_usage_delta,
    assert_can_store,
    get_or_create_company_quota,
)
from .services import (
    StorageError,
    _open_capped_upload,
    delete_object,
    require_company_id,
)
from .signals import storage_object_uploaded

logger = logging.getLogger(__name__)

JSON_KEY_RE = re.compile(r'^[A-Za-z0-9._-]+$')
SCOPE_COMPANY = 'company'
SCOPE_ME = 'me'
CLEAR_SCOPES = frozenset({SCOPE_ME, SCOPE_COMPANY, 'all'})


def isoformat(value) -> str | None:
    if value is None:
        return None
    return value.isoformat().replace('+00:00', 'Z')


def is_company_admin(principal) -> bool:
    return bool(
        getattr(principal, 'is_company_owner', False) or getattr(principal, 'is_staff', False)
    )


def require_user_id(principal) -> int:
    try:
        user_id = int(getattr(principal, 'user_id', 0) or 0)
    except (TypeError, ValueError):
        user_id = 0
    if user_id <= 0:
        raise StorageError('A signed-in user is required.', status=403, code='forbidden')
    return user_id


def validate_app_id_value(app_id: str) -> str:
    value = (app_id or '').strip()
    if not value or len(value) > 80 or not APP_ID_RE.fullmatch(value):
        raise StorageError('App id is not valid.', status=400, code='invalid_app_id')
    return value


def validate_scope(scope: str) -> str:
    value = (scope or '').strip()
    if value not in {SCOPE_COMPANY, SCOPE_ME}:
        raise StorageError('Scope must be company or me.', status=400, code='invalid_scope')
    return value


def validate_json_key(key: str) -> str:
    value = (key or '').strip()
    if (
        not value
        or len(value) > 128
        or not JSON_KEY_RE.fullmatch(value)
        or '..' in value
        or value.startswith('.')
        or value.endswith('.')
    ):
        raise StorageError('JSON key is not valid.', status=400, code='invalid_key')
    return value


def validate_file_path(path: str) -> str:
    raw = (path or '').replace('\\', '/')
    max_len = int(getattr(settings, 'STORAGE_APP_MAX_FILE_PATH_LENGTH', 512))
    if not raw or '\x00' in raw or raw.startswith('/') or len(raw) > max_len:
        raise StorageError('File path is not valid.', status=400, code='invalid_path')
    parts: list[str] = []
    for part in raw.split('/'):
        if part in {'', '.'}:
            continue
        if part in {'.', '..'} or '\x00' in part:
            raise StorageError('File path is not valid.', status=400, code='invalid_path')
        parts.append(part)
    if not parts:
        raise StorageError('File path is not valid.', status=400, code='invalid_path')
    cleaned = '/'.join(parts)
    if len(cleaned) > max_len:
        raise StorageError('File path is not valid.', status=400, code='invalid_path')
    return cleaned


def validate_browse_prefix(prefix: str) -> str:
    raw = (prefix or '').replace('\\', '/').strip()
    if not raw:
        return ''
    if '\x00' in raw or raw.startswith('/'):
        raise StorageError('File path is not valid.', status=400, code='invalid_path')
    parts: list[str] = []
    for part in raw.split('/'):
        if part in {'', '.'}:
            continue
        if part == '..':
            raise StorageError('File path is not valid.', status=400, code='invalid_path')
        parts.append(part)
    return '/'.join(parts)


def app_bucket_name(app_id: str) -> str:
    digest = hashlib.sha256(app_id.encode('utf-8')).hexdigest()[:12]
    slug = slugify(app_id.replace('/', '-')) or 'app'
    slug = slug[:80]
    return f'app-{slug}-{digest}'


def scope_user_id(scope: str, principal) -> int | None:
    if scope == SCOPE_ME:
        return require_user_id(principal)
    return None


def json_object_name(scope: str, principal, key: str) -> str:
    key = validate_json_key(key)
    if scope == SCOPE_COMPANY:
        return f'company/json/{key}.json'
    return f'users/{require_user_id(principal)}/json/{key}.json'


def file_object_name(scope: str, principal, path: str) -> str:
    path = validate_file_path(path)
    if scope == SCOPE_COMPANY:
        return f'company/files/{path}'
    return f'users/{require_user_id(principal)}/files/{path}'


def json_prefix(scope: str, principal) -> str:
    if scope == SCOPE_COMPANY:
        return 'company/json/'
    return f'users/{require_user_id(principal)}/json/'


def files_prefix(scope: str, principal) -> str:
    if scope == SCOPE_COMPANY:
        return 'company/files/'
    return f'users/{require_user_id(principal)}/files/'


def user_scope_prefix(user_id: int) -> str:
    return f'users/{int(user_id)}/'


def quota_owner_id(scope: str, principal) -> int | None:
    """User quota applies to me-scoped objects only."""
    if scope == SCOPE_ME:
        return require_user_id(principal)
    return None


def app_limits(company_id: int) -> CompanyQuota:
    return get_or_create_company_quota(company_id)


def app_bucket_cap_bytes(quota: CompanyQuota) -> int | None:
    if quota.app_max_bucket_bytes:
        return int(quota.app_max_bucket_bytes)
    if not quota.max_bytes:
        return None
    percent = int(getattr(settings, 'STORAGE_APP_DEFAULT_BUCKET_CAP_PERCENT', 10) or 0)
    if percent <= 0:
        return None
    return max(1, int(quota.max_bytes) * percent // 100)


def bucket_used_bytes(bucket: Bucket) -> int:
    total = bucket.files.aggregate(total=Sum('size'))['total']
    return int(total or 0)


def assert_app_bucket_capacity(bucket: Bucket, *, additional_bytes: int, replacing_bytes: int = 0) -> None:
    delta = additional_bytes - replacing_bytes
    if delta <= 0:
        return
    quota = app_limits(bucket.company_id)
    cap = app_bucket_cap_bytes(quota)
    if cap is None:
        return
    used = bucket_used_bytes(bucket)
    if used + delta > cap:
        raise StorageError(
            'App bucket quota exceeded.',
            status=413,
            code='app_bucket_quota_exceeded',
        )


def check_rate_limit(*, company_id: int, user_id: int, app_id: str, write: bool) -> None:
    window = int(getattr(settings, 'STORAGE_APP_RATE_WINDOW_SECONDS', 60) or 60)
    limit = int(
        getattr(
            settings,
            'STORAGE_APP_WRITE_RATE_LIMIT' if write else 'STORAGE_APP_READ_RATE_LIMIT',
            60 if write else 120,
        )
        or 0
    )
    if limit <= 0 or window <= 0:
        return
    slot = int(timezone.now().timestamp()) // window
    kind = 'w' if write else 'r'
    key = f'app-storage:{company_id}:{user_id}:{app_id}:{kind}:{slot}'
    added = cache.add(key, 1, timeout=window + 5)
    if added:
        return
    try:
        count = cache.incr(key)
    except ValueError:
        cache.add(key, 1, timeout=window + 5)
        return
    if count > limit:
        raise StorageError('Rate limit exceeded.', status=429, code='rate_limited')


def _split_etag_list(value: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    in_quotes = False
    for char in value:
        if char == '"':
            in_quotes = not in_quotes
            buf.append(char)
            continue
        if char == ',' and not in_quotes:
            token = ''.join(buf).strip()
            if token:
                tokens.append(token)
            buf = []
            continue
        buf.append(char)
    token = ''.join(buf).strip()
    if token:
        tokens.append(token)
    return tokens


def _normalize_etag_token(token: str) -> tuple[bool, str]:
    raw = token.strip()
    weak = False
    if raw.startswith('W/'):
        weak = True
        raw = raw[2:].strip()
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        raw = raw[1:-1]
    return weak, raw


def parse_etag_header(value: str | None) -> str | None:
    """Return ``*``, a single opaque tag, or None. Prefer ``etag_header_matches`` for lists."""
    parsed = parse_etag_list(value)
    if parsed is None:
        return None
    if parsed == '*':
        return '*'
    if not parsed:
        return None
    return parsed[0][1]


def parse_etag_list(value: str | None) -> str | list[tuple[bool, str]] | None:
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw == '*':
        return '*'
    return [_normalize_etag_token(token) for token in _split_etag_list(raw)]


def etag_matches(current: str, header_value: str | None, *, weak: bool = False) -> bool:
    parsed = parse_etag_list(header_value)
    if parsed is None:
        return True
    if parsed == '*':
        return True
    current = current or ''
    for is_weak, tag in parsed:
        if tag != current:
            continue
        if weak or not is_weak:
            return True
    return False


def assert_preconditions(
    obj: StorageObject | None,
    *,
    if_match: str | None,
    if_none_match: str | None,
) -> None:
    none_match = parse_etag_list(if_none_match)
    match = parse_etag_list(if_match)
    current = (obj.etag or '') if obj is not None else ''
    if none_match == '*' and obj is not None:
        raise StorageError('Precondition failed.', status=412, code='precondition_failed')
    if match is not None:
        if obj is None:
            raise StorageError('Precondition failed.', status=412, code='precondition_failed')
        if match != '*' and not etag_matches(current, if_match, weak=False):
            raise StorageError('Precondition failed.', status=412, code='precondition_failed')
    if none_match not in {None, '*'} and obj is not None and etag_matches(
        current, if_none_match, weak=True
    ):
        raise StorageError('Precondition failed.', status=412, code='precondition_failed')


def json_exceeds_depth(value: Any, max_depth: int) -> bool:
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > max_depth:
            return True
        if isinstance(item, dict):
            next_depth = depth + 1
            if next_depth > max_depth and item:
                return True
            for child in item.values():
                stack.append((child, next_depth))
        elif isinstance(item, list):
            next_depth = depth + 1
            if next_depth > max_depth and item:
                return True
            for child in item:
                stack.append((child, next_depth))
    return False


def _reject_json_constant(name: str):
    raise ValueError(name)


def parse_json_document(raw: bytes) -> tuple[Any, bytes]:
    max_depth = int(getattr(settings, 'STORAGE_APP_JSON_MAX_DEPTH', 32) or 32)
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise StorageError('JSON payload is not valid UTF-8.', status=400, code='invalid_json') from exc
    try:
        value = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise StorageError('JSON payload is not valid.', status=400, code='invalid_json') from exc
    if json_exceeds_depth(value, max_depth):
        raise StorageError('JSON payload is nested too deeply.', status=400, code='invalid_json')
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            separators=(',', ':'),
            allow_nan=False,
        ).encode('utf-8')
    except (ValueError, RecursionError) as exc:
        raise StorageError('JSON payload is not valid.', status=400, code='invalid_json') from exc
    return value, encoded


def get_app_bucket(*, company_id: int, app_id: str) -> Bucket | None:
    return Bucket.objects.filter(
        company_id=company_id,
        kind=BucketKind.APP,
        app_id=app_id,
    ).first()


def ensure_app_bucket(*, company_id: int, app_id: str, app_name: str = '') -> Bucket:
    existing = get_app_bucket(company_id=company_id, app_id=app_id)
    name = (app_name or '').strip()[:120]
    if existing is not None:
        if name and existing.app_name != name:
            existing.app_name = name
            existing.save(update_fields=['app_name', 'updated_at'])
        return existing
    bucket_name = app_bucket_name(app_id)
    try:
        with transaction.atomic():
            return Bucket.objects.create(
                company_id=company_id,
                name=bucket_name,
                kind=BucketKind.APP,
                public=False,
                app_id=app_id,
                app_name=name,
            )
    except IntegrityError:
        existing = get_app_bucket(company_id=company_id, app_id=app_id)
        if existing is None:
            raise
        if name and existing.app_name != name:
            existing.app_name = name
            existing.save(update_fields=['app_name', 'updated_at'])
        return existing


def maybe_update_app_name(bucket: Bucket, app_name: str) -> None:
    name = (app_name or '').strip()[:120]
    if name and bucket.app_name != name:
        bucket.app_name = name
        bucket.save(update_fields=['app_name', 'updated_at'])


def _read_bytes(obj: StorageObject) -> bytes:
    with default_storage.open(obj.storage_key, 'rb') as handle:
        return handle.read()


def _save_bytes(storage_key: str, data: bytes) -> None:
    if default_storage.exists(storage_key):
        default_storage.delete(storage_key)
    default_storage.save(storage_key, ContentFile(data))


def _delete_blob_quietly(storage_key: str | None) -> None:
    if not storage_key:
        return
    try:
        if default_storage.exists(storage_key):
            default_storage.delete(storage_key)
    except Exception:
        logger.exception('Failed to delete app storage blob %s', storage_key)


def _delete_blob_on_commit(storage_key: str | None) -> None:
    if not storage_key:
        return
    transaction.on_commit(lambda key=storage_key: _delete_blob_quietly(key))


def lock_app_bucket(*, company_id: int, app_id: str, app_name: str = '') -> Bucket:
    bucket = ensure_app_bucket(company_id=company_id, app_id=app_id, app_name=app_name)
    try:
        return Bucket.objects.select_for_update().get(pk=bucket.pk, kind=BucketKind.APP)
    except Bucket.DoesNotExist:
        bucket = ensure_app_bucket(company_id=company_id, app_id=app_id, app_name=app_name)
        return Bucket.objects.select_for_update().get(pk=bucket.pk, kind=BucketKind.APP)


def _assert_store(*, company_id: int, user_id: int | None, size: int, replacing: int) -> None:
    try:
        assert_can_store(
            company_id=company_id,
            user_id=user_id,
            additional_bytes=size,
            replacing_bytes=replacing,
        )
    except QuotaExceeded as exc:
        raise StorageError(str(exc), status=413, code=exc.code) from exc


def _count_json_keys(bucket: Bucket, prefix: str) -> int:
    return StorageObject.objects.filter(bucket=bucket, name__startswith=prefix, name__endswith='.json').count()


def put_json_document(
    *,
    principal,
    app_id: str,
    scope: str,
    key: str,
    raw: bytes,
    if_match: str | None,
    if_none_match: str | None,
    app_name: str = '',
    request=None,
) -> tuple[StorageObject, bool]:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    scope = validate_scope(scope)
    object_name = json_object_name(scope, principal, key)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=True)

    quota = app_limits(company_id)
    if len(raw) > int(quota.app_max_document_bytes):
        raise StorageError('JSON document is too large.', status=413, code='app_document_too_large')
    _value, encoded = parse_json_document(raw)
    if len(encoded) > int(quota.app_max_document_bytes):
        raise StorageError('JSON document is too large.', status=413, code='app_document_too_large')

    owner_id = quota_owner_id(scope, principal)
    prefix = json_prefix(scope, principal)
    new_key: str | None = None

    try:
        with transaction.atomic():
            bucket = lock_app_bucket(company_id=company_id, app_id=app_id, app_name=app_name)
            existing = (
                StorageObject.objects.select_for_update()
                .filter(bucket=bucket, name=object_name)
                .first()
            )
            assert_preconditions(existing, if_match=if_match, if_none_match=if_none_match)
            created = existing is None
            if created and _count_json_keys(bucket, prefix) >= int(quota.app_max_keys_per_scope):
                raise StorageError('App key limit reached.', status=413, code='app_key_limit')
            replacing = existing.size if existing is not None else 0
            _assert_store(
                company_id=company_id,
                user_id=owner_id,
                size=len(encoded),
                replacing=replacing,
            )
            assert_app_bucket_capacity(bucket, additional_bytes=len(encoded), replacing_bytes=replacing)

            etag = content_etag(encoded)
            if existing is None:
                object_id = uuid.uuid4()
                storage_key = build_storage_key(
                    company_id=company_id,
                    bucket_name=bucket.name,
                    object_name=object_name,
                    object_id=object_id,
                )
                new_key = storage_key
                _save_bytes(storage_key, encoded)
                try:
                    obj = StorageObject.objects.create(
                        id=object_id,
                        bucket=bucket,
                        name=object_name,
                        company_id=company_id,
                        owner_id=owner_id,
                        size=len(encoded),
                        etag=etag,
                        mime_type='application/json',
                        metadata={'app_id': app_id, 'scope': scope, 'kind': 'json'},
                        storage_key=storage_key,
                    )
                except IntegrityError as exc:
                    _delete_blob_quietly(storage_key)
                    new_key = None
                    if parse_etag_list(if_none_match) == '*':
                        raise StorageError(
                            'Precondition failed.',
                            status=412,
                            code='precondition_failed',
                        ) from exc
                    existing = (
                        StorageObject.objects.select_for_update()
                        .filter(bucket=bucket, name=object_name)
                        .first()
                    )
                    if existing is None:
                        raise StorageError(
                            'The resource already exists',
                            status=400,
                            code='resource_already_exists',
                        ) from exc
                    created = False
                    replacing = existing.size
                    _assert_store(
                        company_id=company_id,
                        user_id=owner_id,
                        size=len(encoded),
                        replacing=replacing,
                    )
                    new_id = uuid.uuid4()
                    new_key = build_storage_key(
                        company_id=company_id,
                        bucket_name=bucket.name,
                        object_name=object_name,
                        object_id=new_id,
                    )
                    old_key = existing.storage_key
                    _save_bytes(new_key, encoded)
                    existing.size = len(encoded)
                    existing.etag = etag
                    existing.mime_type = 'application/json'
                    existing.storage_key = new_key
                    existing.version = int(existing.version or 1) + 1
                    existing.metadata = {'app_id': app_id, 'scope': scope, 'kind': 'json'}
                    existing.save(
                        update_fields=[
                            'size',
                            'etag',
                            'mime_type',
                            'storage_key',
                            'version',
                            'metadata',
                            'updated_at',
                        ]
                    )
                    apply_usage_delta(
                        company_id=company_id,
                        user_id=owner_id,
                        delta=len(encoded) - replacing,
                    )
                    if old_key and old_key != new_key:
                        _delete_blob_on_commit(old_key)
                    obj = existing
                    new_key = None
                else:
                    apply_usage_delta(company_id=company_id, user_id=owner_id, delta=len(encoded))
            else:
                new_id = uuid.uuid4()
                new_key = build_storage_key(
                    company_id=company_id,
                    bucket_name=bucket.name,
                    object_name=object_name,
                    object_id=new_id,
                )
                old_key = existing.storage_key
                _save_bytes(new_key, encoded)
                existing.size = len(encoded)
                existing.etag = etag
                existing.mime_type = 'application/json'
                existing.storage_key = new_key
                existing.version = int(existing.version or 1) + 1
                existing.metadata = {'app_id': app_id, 'scope': scope, 'kind': 'json'}
                existing.save(
                    update_fields=[
                        'size',
                        'etag',
                        'mime_type',
                        'storage_key',
                        'version',
                        'metadata',
                        'updated_at',
                    ]
                )
                apply_usage_delta(
                    company_id=company_id,
                    user_id=owner_id,
                    delta=len(encoded) - replacing,
                )
                if old_key and old_key != new_key:
                    _delete_blob_on_commit(old_key)
                obj = existing
            new_key = None
    except Exception:
        _delete_blob_quietly(new_key)
        raise

    storage_object_uploaded.send(
        sender=StorageObject,
        instance=obj,
        created=created,
        request=request,
    )
    return obj, created


def get_json_document(*, principal, app_id: str, scope: str, key: str) -> tuple[StorageObject, Any]:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    scope = validate_scope(scope)
    object_name = json_object_name(scope, principal, key)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=False)
    bucket = get_app_bucket(company_id=company_id, app_id=app_id)
    if bucket is None:
        raise StorageError('JSON document not found.', status=404, code='not_found')
    obj = StorageObject.objects.filter(bucket=bucket, name=object_name).first()
    if obj is None:
        raise StorageError('JSON document not found.', status=404, code='not_found')
    raw = _read_bytes(obj)
    try:
        value = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StorageError('Stored JSON is not valid.', status=500, code='invalid_json') from exc
    return obj, value


def list_json_documents(*, principal, app_id: str, scope: str) -> list[dict]:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    scope = validate_scope(scope)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=False)
    bucket = get_app_bucket(company_id=company_id, app_id=app_id)
    if bucket is None:
        return []
    prefix = json_prefix(scope, principal)
    rows = []
    for obj in StorageObject.objects.filter(
        bucket=bucket, name__startswith=prefix, name__endswith='.json'
    ).order_by('name'):
        key = obj.name[len(prefix) : -len('.json')]
        rows.append(
            {
                'key': key,
                'size': obj.size,
                'etag': obj.etag,
                'updated_at': isoformat(obj.updated_at),
            }
        )
    return rows


def delete_json_document(
    *,
    principal,
    app_id: str,
    scope: str,
    key: str,
    if_match: str | None,
    request=None,
) -> None:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    scope = validate_scope(scope)
    object_name = json_object_name(scope, principal, key)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=True)
    with transaction.atomic():
        bucket = (
            Bucket.objects.select_for_update()
            .filter(company_id=company_id, kind=BucketKind.APP, app_id=app_id)
            .first()
        )
        if bucket is None:
            raise StorageError('JSON document not found.', status=404, code='not_found')
        obj = (
            StorageObject.objects.select_for_update()
            .filter(bucket=bucket, name=object_name)
            .first()
        )
        if obj is None:
            raise StorageError('JSON document not found.', status=404, code='not_found')
        assert_preconditions(obj, if_match=if_match, if_none_match=None)
        delete_object(obj, request=request)
        _delete_bucket_if_empty(bucket)


def put_file(
    *,
    principal,
    app_id: str,
    scope: str,
    path: str,
    fileobj: BinaryIO | File,
    content_type: str | None,
    upsert: bool,
    app_name: str = '',
    request=None,
) -> tuple[StorageObject, bool]:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    scope = validate_scope(scope)
    object_name = file_object_name(scope, principal, path)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=True)

    quota = app_limits(company_id)
    max_bytes = int(quota.app_max_file_bytes)
    try:
        etag, size, source, close_source = _open_capped_upload(fileobj, max_bytes, request=request)
    except StorageError as exc:
        if exc.code == 'payload_too_large':
            raise StorageError('File is too large.', status=413, code='app_file_too_large') from exc
        raise

    try:
        owner_id = quota_owner_id(scope, principal)
        mime = normalize_mime_type(content_type, object_name)
        saved = None
        try:
            with transaction.atomic():
                bucket = lock_app_bucket(company_id=company_id, app_id=app_id, app_name=app_name)
                existing = (
                    StorageObject.objects.select_for_update()
                    .filter(bucket=bucket, name=object_name)
                    .first()
                )
                if existing is not None and not upsert:
                    raise StorageError('The resource already exists', status=400, code='resource_already_exists')
                replacing = existing.size if existing is not None else 0
                _assert_store(company_id=company_id, user_id=owner_id, size=size, replacing=replacing)
                assert_app_bucket_capacity(bucket, additional_bytes=size, replacing_bytes=replacing)
                created = existing is None
                object_id = uuid.uuid4()
                storage_key = build_storage_key(
                    company_id=company_id,
                    bucket_name=bucket.name,
                    object_name=object_name,
                    object_id=object_id,
                )
                source.seek(0)
                saved = default_storage.save(storage_key, source if isinstance(source, File) else File(source))
                if existing is None:
                    try:
                        obj = StorageObject.objects.create(
                            id=object_id,
                            bucket=bucket,
                            name=object_name,
                            company_id=company_id,
                            owner_id=owner_id,
                            size=size,
                            etag=etag,
                            mime_type=mime,
                            metadata={'app_id': app_id, 'scope': scope, 'kind': 'file'},
                            storage_key=saved,
                        )
                    except IntegrityError as exc:
                        _delete_blob_quietly(saved)
                        saved = None
                        raise StorageError(
                            'The resource already exists',
                            status=400,
                            code='resource_already_exists',
                        ) from exc
                    apply_usage_delta(company_id=company_id, user_id=owner_id, delta=size)
                else:
                    old_key = existing.storage_key
                    existing.size = size
                    existing.etag = etag
                    existing.mime_type = mime
                    existing.storage_key = saved
                    existing.version = int(existing.version or 1) + 1
                    existing.metadata = {'app_id': app_id, 'scope': scope, 'kind': 'file'}
                    existing.save(
                        update_fields=[
                            'size',
                            'etag',
                            'mime_type',
                            'storage_key',
                            'version',
                            'metadata',
                            'updated_at',
                        ]
                    )
                    apply_usage_delta(company_id=company_id, user_id=owner_id, delta=size - replacing)
                    if old_key and old_key != saved:
                        _delete_blob_on_commit(old_key)
                    obj = existing
                saved = None
        except Exception:
            _delete_blob_quietly(saved)
            raise
        storage_object_uploaded.send(
            sender=StorageObject,
            instance=obj,
            created=created,
            request=request,
        )
        return obj, created
    finally:
        if close_source:
            close_source()


def get_file(*, principal, app_id: str, scope: str, path: str) -> StorageObject:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    scope = validate_scope(scope)
    object_name = file_object_name(scope, principal, path)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=False)
    bucket = get_app_bucket(company_id=company_id, app_id=app_id)
    if bucket is None:
        raise StorageError('File not found.', status=404, code='not_found')
    obj = StorageObject.objects.filter(bucket=bucket, name=object_name).first()
    if obj is None:
        raise StorageError('File not found.', status=404, code='not_found')
    return obj


def list_files(*, principal, app_id: str, scope: str, prefix: str = '') -> list[dict]:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    scope = validate_scope(scope)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=False)
    extra = validate_browse_prefix(prefix)
    bucket = get_app_bucket(company_id=company_id, app_id=app_id)
    if bucket is None:
        return []
    base = files_prefix(scope, principal)
    rows = []
    qs = StorageObject.objects.filter(bucket=bucket, name__startswith=base).order_by('name')
    if extra:
        qs = qs.filter(Q(name=base + extra) | Q(name__startswith=base + extra.rstrip('/') + '/'))
    for obj in qs:
        rel = obj.name[len(base) :]
        rows.append(
            {
                'path': rel,
                'size': obj.size,
                'etag': obj.etag,
                'mime_type': obj.mime_type,
                'updated_at': isoformat(obj.updated_at),
            }
        )
    return rows


def delete_file(*, principal, app_id: str, scope: str, path: str, request=None) -> None:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    scope = validate_scope(scope)
    object_name = file_object_name(scope, principal, path)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=True)
    with transaction.atomic():
        bucket = (
            Bucket.objects.select_for_update()
            .filter(company_id=company_id, kind=BucketKind.APP, app_id=app_id)
            .first()
        )
        if bucket is None:
            raise StorageError('File not found.', status=404, code='not_found')
        obj = (
            StorageObject.objects.select_for_update()
            .filter(bucket=bucket, name=object_name)
            .first()
        )
        if obj is None:
            raise StorageError('File not found.', status=404, code='not_found')
        delete_object(obj, request=request)
        _delete_bucket_if_empty(bucket)


def delete_files(*, principal, app_id: str, scope: str, paths: list[str], request=None) -> list[str]:
    deleted: list[str] = []
    for raw in paths:
        try:
            delete_file(principal=principal, app_id=app_id, scope=scope, path=raw, request=request)
        except StorageError as exc:
            if exc.status == 404:
                continue
            raise
        deleted.append(validate_file_path(raw))
    return deleted


def _bytes_for_prefix(bucket: Bucket, prefix: str) -> int:
    total = bucket.files.filter(name__startswith=prefix).aggregate(total=Sum('size'))['total']
    return int(total or 0)


def _visible_object_count(bucket: Bucket, *, user_id: int, include_all_users: bool) -> int:
    qs = bucket.files.all()
    if include_all_users:
        return qs.count()
    return qs.filter(
        Q(name__startswith='company/') | Q(name__startswith=user_scope_prefix(user_id))
    ).count()


def usage_breakdown(bucket: Bucket, *, user_id: int, include_all_users: bool) -> dict:
    company_bytes = _bytes_for_prefix(bucket, 'company/')
    user_bytes = _bytes_for_prefix(bucket, user_scope_prefix(user_id))
    all_users_bytes = _bytes_for_prefix(bucket, 'users/')
    total_bytes = bucket_used_bytes(bucket) if include_all_users else company_bytes + user_bytes
    payload = {
        'app_id': bucket.app_id,
        'app_name': bucket.app_name or '',
        'bucket_name': bucket.name,
        'company_bytes': company_bytes,
        'user_bytes': user_bytes,
        'total_bytes': total_bytes,
        'object_count': _visible_object_count(
            bucket, user_id=user_id, include_all_users=include_all_users
        ),
        'updated_at': isoformat(bucket.updated_at),
    }
    if include_all_users:
        payload['all_users_bytes'] = all_users_bytes
    return payload


def list_app_buckets(*, principal) -> list[dict]:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    admin = is_company_admin(principal)
    rows = []
    for bucket in Bucket.objects.filter(company_id=company_id, kind=BucketKind.APP).order_by('app_id'):
        rows.append(usage_breakdown(bucket, user_id=user_id, include_all_users=admin))
    return rows


def app_usage_summary(*, principal, app_id: str) -> dict:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=False)
    quota = app_limits(company_id)
    cap = app_bucket_cap_bytes(quota)
    bucket = get_app_bucket(company_id=company_id, app_id=app_id)
    if bucket is None:
        return {
            'user_bytes': 0,
            'company_bytes': 0,
            'total_bytes': 0,
            'limit_bytes': cap,
        }
    user_bytes = _bytes_for_prefix(bucket, user_scope_prefix(user_id))
    company_bytes = _bytes_for_prefix(bucket, 'company/')
    total_bytes = (
        bucket_used_bytes(bucket) if is_company_admin(principal) else user_bytes + company_bytes
    )
    return {
        'user_bytes': user_bytes,
        'company_bytes': company_bytes,
        'total_bytes': total_bytes,
        'limit_bytes': cap,
    }


def _visible_browse_prefixes(principal) -> list[str] | None:
    """None means every prefix (owners/staff)."""
    if is_company_admin(principal):
        return None
    return ['company/', user_scope_prefix(require_user_id(principal))]


def _browse_allowed(principal, object_name: str) -> bool:
    allowed = _visible_browse_prefixes(principal)
    if allowed is None:
        return object_name.startswith(('company/', 'users/'))
    return any(object_name.startswith(prefix) for prefix in allowed)


def browse_listing(*, principal, app_id: str, prefix: str = '') -> dict:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=False)
    prefix = validate_browse_prefix(prefix)
    visible_prefix = prefix if (not prefix or prefix.endswith('/')) else prefix + '/'
    if prefix and not _browse_allowed(principal, visible_prefix) and not _browse_allowed(principal, prefix):
        raise StorageError('Forbidden.', status=403, code='forbidden')
    bucket = get_app_bucket(company_id=company_id, app_id=app_id)
    entries: list[dict] = []
    if bucket is None:
        if not prefix:
            entries = _root_browse_folders(principal)
        return {'prefix': prefix, 'entries': entries}

    names = list(bucket.files.order_by('name').values_list('name', 'size', 'etag', 'mime_type', 'updated_at'))
    visible = [row for row in names if _browse_allowed(principal, row[0])]
    if not prefix:
        entries.append({'name': 'company', 'path': 'company', 'type': 'folder'})
        if is_company_admin(principal):
            entries.append({'name': 'users', 'path': 'users', 'type': 'folder'})
        else:
            entries.append(
                {
                    'name': str(user_id),
                    'path': f'users/{user_id}',
                    'type': 'folder',
                }
            )
        return {'prefix': prefix, 'entries': entries}

    folder_names: set[str] = set()
    files: list[dict] = []
    base = prefix.rstrip('/') + '/'
    for name, size, etag, mime_type, updated_at in visible:
        if name == prefix:
            files.append(
                {
                    'name': name.rsplit('/', 1)[-1],
                    'path': name,
                    'type': 'file',
                    'size': size,
                    'etag': etag,
                    'mime_type': mime_type,
                    'updated_at': isoformat(updated_at),
                }
            )
            continue
        if not name.startswith(base):
            continue
        rest = name[len(base) :]
        if '/' in rest:
            folder_names.add(rest.split('/', 1)[0])
        elif rest:
            files.append(
                {
                    'name': rest,
                    'path': name,
                    'type': 'file',
                    'size': size,
                    'etag': etag,
                    'mime_type': mime_type,
                    'updated_at': isoformat(updated_at),
                }
            )
    for folder in sorted(folder_names):
        entries.append({'name': folder, 'path': f'{prefix.rstrip("/")}/{folder}', 'type': 'folder'})
    entries.extend(files)
    return {'prefix': prefix, 'entries': entries}


def _root_browse_folders(principal) -> list[dict]:
    user_id = require_user_id(principal)
    entries = [{'name': 'company', 'path': 'company', 'type': 'folder'}]
    if is_company_admin(principal):
        entries.append({'name': 'users', 'path': 'users', 'type': 'folder'})
    else:
        entries.append({'name': str(user_id), 'path': f'users/{user_id}', 'type': 'folder'})
    return entries


def browse_file(*, principal, app_id: str, path: str) -> StorageObject:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=False)
    object_name = validate_browse_prefix(path)
    if not object_name or not _browse_allowed(principal, object_name):
        raise StorageError('Forbidden.', status=403, code='forbidden')
    bucket = get_app_bucket(company_id=company_id, app_id=app_id)
    if bucket is None:
        raise StorageError('File not found.', status=404, code='not_found')
    obj = StorageObject.objects.filter(bucket=bucket, name=object_name).first()
    if obj is None:
        raise StorageError('File not found.', status=404, code='not_found')
    return obj


def _delete_objects(qs, *, request=None) -> int:
    count = 0
    for obj in list(qs):
        delete_object(obj, request=request)
        count += 1
    return count


def _delete_bucket_if_empty(bucket: Bucket) -> None:
    with transaction.atomic():
        locked = Bucket.objects.select_for_update().filter(pk=bucket.pk).first()
        if locked is not None and not locked.files.exists():
            locked.delete()


def clear_app_scope(*, principal, app_id: str, scope: str, request=None) -> dict:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    scope = (scope or '').strip()
    if scope not in CLEAR_SCOPES:
        raise StorageError('Scope must be me, company, or all.', status=400, code='invalid_scope')
    if scope in {SCOPE_COMPANY, 'all'} and not is_company_admin(principal):
        raise StorageError('Company owner or staff required.', status=403, code='forbidden')
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=True)
    with transaction.atomic():
        bucket = (
            Bucket.objects.select_for_update()
            .filter(company_id=company_id, kind=BucketKind.APP, app_id=app_id)
            .first()
        )
        if bucket is None:
            return {'deleted': 0, 'scope': scope}
        if scope == SCOPE_ME:
            qs = bucket.files.filter(name__startswith=user_scope_prefix(user_id))
        elif scope == SCOPE_COMPANY:
            qs = bucket.files.filter(name__startswith='company/')
        else:
            qs = bucket.files.all()
        deleted = _delete_objects(qs, request=request)
        _delete_bucket_if_empty(bucket)
        return {'deleted': deleted, 'scope': scope}


def delete_app_bucket(*, principal, app_id: str, request=None) -> dict:
    company_id = require_company_id(principal)
    user_id = require_user_id(principal)
    app_id = validate_app_id_value(app_id)
    if not is_company_admin(principal):
        raise StorageError('Company owner or staff required.', status=403, code='forbidden')
    check_rate_limit(company_id=company_id, user_id=user_id, app_id=app_id, write=True)
    with transaction.atomic():
        bucket = (
            Bucket.objects.select_for_update()
            .filter(company_id=company_id, kind=BucketKind.APP, app_id=app_id)
            .first()
        )
        if bucket is None:
            raise StorageError('App bucket not found.', status=404, code='not_found')
        deleted = _delete_objects(bucket.files.all(), request=request)
        bucket.delete()
        return {'deleted': deleted}


def by_app_stats(*, company_id: int | None, user_id: int | None, include_all_users: bool) -> list[dict]:
    buckets = Bucket.objects.filter(kind=BucketKind.APP)
    if company_id is not None:
        buckets = buckets.filter(company_id=company_id)
    rows = []
    for bucket in buckets.order_by('company_id', 'app_id'):
        payload = usage_breakdown(
            bucket,
            user_id=int(user_id or 0),
            include_all_users=include_all_users,
        )
        payload['company_id'] = bucket.company_id
        rows.append(payload)
    return rows
