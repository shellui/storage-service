"""
Django settings for Shellui storage-service.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tomllib
from datetime import timedelta
from pathlib import Path

import dj_database_url
from dotenv import load_dotenv
from django.core.exceptions import ImproperlyConfigured
from shellui_django.admin_sso import admin_sso_from_env

from config.s3utils import (
    infer_addressing_style,
    infer_s3_region,
    normalize_custom_domain,
    normalize_s3_endpoint,
)

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / '.env')


def _env_csv(name, default):
    raw = os.getenv(name, '').strip()
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(',') if item.strip()]


_DURATION_RE = re.compile(r'^(\d+(?:\.\d+)?)(s|m|h|d)?$', re.IGNORECASE)
_DURATION_UNITS = {
    's': 1,
    'm': 60,
    'h': 3600,
    'd': 86400,
}


def _env_duration(name, default):
    raw = os.getenv(name, '').strip()
    if not raw:
        return default
    match = _DURATION_RE.fullmatch(raw)
    if not match:
        raise ImproperlyConfigured(
            f'{name} must be a duration like 30s, 5m, 2h, or 7d (bare integer = seconds). '
            f'Got: {raw!r}'
        )
    amount = float(match.group(1))
    unit = (match.group(2) or 's').lower()
    if amount <= 0:
        raise ImproperlyConfigured(f'{name} must be greater than zero. Got: {raw!r}')
    return timedelta(seconds=amount * _DURATION_UNITS[unit])


def _env_float(name, default):
    raw = os.getenv(name, '').strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ImproperlyConfigured(f'{name} must be a number. Got: {raw!r}') from exc


def _env_int(name, default):
    raw = os.getenv(name, '').strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ImproperlyConfigured(f'{name} must be an integer. Got: {raw!r}') from exc


def _env_bool(name, default: bool) -> bool:
    raw = os.getenv(name, '').strip()
    if not raw:
        return default
    return raw.lower() in {'1', 'true', 'yes', 'on'}


def _celery_broker_url(redis_url: str, override: str) -> str:
    """Broker for the scheduled jobs: ``CELERY_BROKER_URL`` when set, else ``REDIS_URL``."""
    return (override or '').strip() or (redis_url or '').strip()


def scheduled_jobs_beat_schedule() -> dict:
    """
    Celery beat entries for the scheduled jobs.

    ``expires`` drops a message that waited longer than its period (worker down or
    busy), so a backlog never turns into a burst of runs.
    """
    from celery.schedules import crontab

    return {
        'purge-deleted-companies': {
            'task': 'actions.purge_deleted_companies',
            'schedule': timedelta(seconds=60),
            'options': {'expires': 55},
        },
        'retry-webhooks': {
            'task': 'actions.retry_webhooks',
            'schedule': timedelta(seconds=60),
            'options': {'expires': 55},
        },
        'purge-expired-data': {
            'task': 'actions.purge_expired_data',
            # Hourly at minute 17: off the top of the hour, where many jobs start.
            'schedule': crontab(minute=17),
            'options': {'expires': 3000},
        },
    }


def _caches_config(redis_url: str) -> dict:
    """
    Shared cache for auth rate limits, access-token denylist, and activity throttles.

    When ``REDIS_URL`` is set, use Django's Redis backend (requires the ``redis`` package).
    Otherwise use in-process LocMem (fine for single-process dev; not shared across Gunicorn workers).
    """
    if redis_url:
        return {
            'default': {
                'BACKEND': 'django.core.cache.backends.redis.RedisCache',
                'LOCATION': redis_url,
            }
        }
    return {
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
            'LOCATION': 'identity-service-auth',
        }
    }


def _env_bytes(name, default):
    """Parse byte sizes: bare int, or suffixes K/M/G/T (binary, 1024-based)."""
    raw = os.getenv(name, '').strip()
    if not raw:
        return default
    match = re.fullmatch(r'(\d+)([KkMmGgTt])?', raw)
    if not match:
        raise ImproperlyConfigured(
            f'{name} must be an integer byte count or size like 10G, 500M. Got: {raw!r}'
        )
    amount = int(match.group(1))
    unit = (match.group(2) or '').upper()
    multipliers = {'': 1, 'K': 1024, 'M': 1024**2, 'G': 1024**3, 'T': 1024**4}
    return amount * multipliers[unit]


_secret_key = os.getenv('SECRET_KEY', '').strip()
if not _secret_key:
    raise ImproperlyConfigured(
        '\n'
        'SECRET_KEY is not set. storage-service cannot start.\n'
        '\n'
        'How to fix:\n'
        '  Local: cp .env.example .env, then set SECRET_KEY in .env.\n'
        '  Production: python manage.py generate_env --host storage.example.com\n'
        '  prints every required setting with a fresh SECRET_KEY.\n'
    )
SECRET_KEY = _secret_key

DEBUG = os.getenv('DEBUG', 'false').strip().lower() in {'1', 'true', 'yes', 'on'}
# True during Django test runs (see manage.py). Used for connector dev simulation in tests only.
TEST_MODE = os.getenv('TEST_MODE', 'false').strip().lower() in {'1', 'true', 'yes', 'on'}
# One-time web bootstrap token for creating the first superuser when DEBUG=false.
# When unset, use `manage.py createsuperuser` instead of the public form at `/`.
SETUP_TOKEN = os.getenv('SETUP_TOKEN', '').strip()
LOG_LEVEL = os.getenv('LOG_LEVEL', 'DEBUG' if DEBUG else 'INFO').strip().upper() or (
    'DEBUG' if DEBUG else 'INFO'
)

ALLOWED_HOSTS = _env_csv('ALLOWED_HOSTS', ('localhost', '127.0.0.1'))
CSRF_TRUSTED_ORIGINS = _env_csv(
    'CSRF_TRUSTED_ORIGINS',
    (
        'http://localhost:8001',
        'http://127.0.0.1:8001',
        'http://localhost:8002',
        'http://127.0.0.1:8002',
        'http://localhost:4000',
        'http://127.0.0.1:4000',
        'http://localhost:5174',
        'http://127.0.0.1:5174',
        'http://localhost:5175',
        'http://127.0.0.1:5175',
        'https://admin.shellui.com',
    ),
)
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')


def _project_version():
    pyproject = BASE_DIR / 'pyproject.toml'
    with pyproject.open('rb') as fh:
        data = tomllib.load(fh)
    version = str(data.get('project', {}).get('version', '')).strip()
    if not version:
        raise ImproperlyConfigured(f'project.version is missing in {pyproject}')
    return version


VERSION = _project_version()

INSTALLED_APPS = [
    # Before django.contrib.admin: its admin/login.html adds Connect with Shellui.
    'shellui_django.admin_sso',
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'corsheaders',
    'rest_framework',
    'drf_spectacular',
    'drf_spectacular_sidecar',
    'storages',
    'config.apps.ConfigConfig',
    'apps.authapi',
    'apps.storage',
    'apps.actions',
    'apps.webdav',
]

# Django admin sign-in with a Shellui identity staff account. Off until ADMIN_SSO_CLIENT_ID is set.
SHELLUI_ADMIN_SSO = admin_sso_from_env(
    {
        'ADMIN_SSO_CLIENT_ID': os.getenv('ADMIN_SSO_CLIENT_ID', ''),
        'ADMIN_SSO_CLIENT_SECRET': os.getenv('ADMIN_SSO_CLIENT_SECRET', ''),
        'ADMIN_SSO_ISSUER': os.getenv('ADMIN_SSO_ISSUER', ''),
        'ADMIN_SSO_JWKS': os.getenv('ADMIN_SSO_JWKS', ''),
        'ADMIN_SSO_REDIRECT_URI': os.getenv('ADMIN_SSO_REDIRECT_URI', ''),
    },
    debug=DEBUG,
)

REST_FRAMEWORK = {
    'DEFAULT_SCHEMA_CLASS': 'apps.authapi.mcp_schema.McpAutoSchema',
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'apps.authapi.authentication.IdentityJWKSAuthentication',
    ],
    'DEFAULT_PERMISSION_CLASSES': [
        'apps.authapi.permissions.IsAuthenticatedPrincipal',
    ],
    'EXCEPTION_HANDLER': 'config.exceptions.exception_handler',
    # JSON only: browsers get the same error body as API clients, never the
    # browsable API page. Views that need another format set renderer_classes.
    'DEFAULT_RENDERER_CLASSES': [
        'rest_framework.renderers.JSONRenderer',
    ],
}

SPECTACULAR_SETTINGS = {
    'TITLE': 'Shellui Storage API',
    'DESCRIPTION': (
        'Object storage API for Shellui. '
        'Authenticate with a Bearer JWT issued by identity-service. '
        'Use **Authorize** and enter `Bearer <token>` or paste the raw JWT.'
    ),
    'VERSION': VERSION,
    'SERVE_INCLUDE_SCHEMA': False,
    # ReDoc and Swagger UI ship from the sidecar package, pinned with the app, and are served
    # from our own static files. The CDN's redoc@latest moved to 3.x (an ES module) and broke
    # the page, so nothing on the docs pages loads from an unpinned CDN anymore.
    'REDOC_DIST': 'SIDECAR',
    'SWAGGER_UI_DIST': 'SIDECAR',
    'SWAGGER_UI_FAVICON_HREF': 'SIDECAR',
    'SWAGGER_UI_SETTINGS': {
        'persistAuthorization': True,
    },
    'TAGS': [
        {'name': 'buckets', 'description': 'Create and manage storage buckets.'},
        {'name': 'connectors', 'description': 'External read-only connector mounts (company owner).'},
        {'name': 'objects', 'description': 'Upload, download, list, move, copy, and delete objects.'},
        {'name': 'access', 'description': 'Path-level access grants (invite / restrict / block).'},
        {'name': 'share', 'description': 'Capability share links for anonymous downloads.'},
        {'name': 'quotas', 'description': 'Company and per-user storage quotas.'},
        {'name': 'actions', 'description': 'Shellui Actions webhook rules and deliveries.'},
        {'name': 'event-log', 'description': 'Company domain event log for auditing.'},
        {'name': 'health', 'description': 'Service health checks.'},
        {'name': 'mcp-tools', 'description': 'Operations exposed to Shellui MCP agents.'},
    ],
    'PREPROCESSING_HOOKS': ['apps.authapi.spectacular_hooks.preprocessing_exclude_internal_endpoints'],
    'POSTPROCESSING_HOOKS': ['apps.authapi.spectacular_hooks.postprocess_mcp_tool_tags'],
}

# Outbound signed assertions to identity-service MCP internal APIs (revocations and approvals).
SIMPLE_JWT = {
    'SIGNING_KEY': _secret_key,
    'ALGORITHM': 'HS256',
    'ISSUER': os.getenv('IDENTITY_ISSUER', '').strip() or None,
}

MCP_RATE_LIMITS = {
    'default': {'limit': 120, 'window': 60},
    'mcp_agent': {'limit': _env_int('MCP_RATE_LIMIT_AGENT', 120), 'window': 60},
}

MIDDLEWARE = [
    # Outermost: every response, including /health/live and redirects, carries X-Request-ID.
    'config.request_context.RequestIdMiddleware',
    # First: /health/live answers before host checks, https redirect, sessions and DB.
    'config.liveness.LivenessMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'corsheaders.middleware.CorsMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'config.telemetry.ShelluiSpanMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'

# Branded page for browsers, JSON under the API prefixes (config/errors.py).
CSRF_FAILURE_VIEW = 'config.errors.csrf_failure'

# Shared cache, and the broker for the scheduled jobs. Required when DEBUG=false:
# authapi.E004 and the Docker entrypoint refuse to start without it.
REDIS_URL = os.getenv('REDIS_URL', '').strip()
CACHES = _caches_config(REDIS_URL)

# Scheduled jobs (Celery worker + beat, started by the Docker entrypoint).
# See docs/maintenance-jobs.md. The broker is REDIS_URL unless CELERY_BROKER_URL is set.
# SCHEDULER_ENABLED is read by the entrypoint; it is here so tests and checks see it.
SCHEDULER_ENABLED = _env_bool('SCHEDULER_ENABLED', True)
CELERY_BROKER_URL = _celery_broker_url(REDIS_URL, os.getenv('CELERY_BROKER_URL', ''))
# Own queue and lock prefix, so services sharing one Redis never take each other's tasks.
CELERY_TASK_DEFAULT_QUEUE = 'storage-service'
SCHEDULER_LOCK_PREFIX = 'storage-service:scheduler'
CELERY_TIMEZONE = 'UTC'
CELERY_ENABLE_UTC = True
CELERY_TASK_IGNORE_RESULT = True
CELERY_RESULT_EXPIRES = None
CELERY_RESULT_BACKEND = None
CELERY_TASK_SERIALIZER = 'json'
CELERY_ACCEPT_CONTENT = ['json']
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_WORKER_HIJACK_ROOT_LOGGER = False
CELERY_WORKER_REDIRECT_STDOUTS = False
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
CELERY_BEAT_SCHEDULE = scheduled_jobs_beat_schedule()
# In-memory scheduler. PersistentScheduler writes a shelve/dbm file, and on
# Python 3.13 and later the default dbm is sqlite, which can crash Beat with
# "locking protocol". Last-run times are not kept; the schedule is CELERY_BEAT_SCHEDULE.
CELERY_BEAT_SCHEDULER = 'celery.beat.Scheduler'

POSTGRES_DATABASE_URL = os.getenv('POSTGRES_DATABASE_URL', '').strip()

POSTGRES_SSL_REQUIRE = _env_bool('POSTGRES_SSL_REQUIRE', not DEBUG)

if POSTGRES_DATABASE_URL:
    DATABASES = {
        'default': dj_database_url.parse(
            POSTGRES_DATABASE_URL,
            conn_max_age=600,
            ssl_require=POSTGRES_SSL_REQUIRE,
        )
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': os.getenv('SQLITE_PATH', str(BASE_DIR / 'db.sqlite3')),
        }
    }

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

STATIC_URL = 'static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STATICFILES_DIRS = [BASE_DIR / 'static']

if DEBUG:
    # Local dev: serve assets from STATICFILES_DIRS without collectstatic.
    WHITENOISE_USE_FINDERS = True
    WHITENOISE_AUTOREFRESH = True

MEDIA_URL = '/media/'
_media_root = os.getenv('MEDIA_ROOT', '').strip()
MEDIA_ROOT = Path(_media_root) if _media_root else (BASE_DIR / 'data' / 'media')

# ---------------------------------------------------------------------------
# Object storage backend: s3 (default for production) or filesystem
# ---------------------------------------------------------------------------
STORAGE_BACKEND = os.getenv('STORAGE_BACKEND', '').strip().lower() or 'filesystem'
if STORAGE_BACKEND not in {'s3', 'filesystem'}:
    raise ImproperlyConfigured(
        f'STORAGE_BACKEND must be "s3" or "filesystem". Got: {STORAGE_BACKEND!r}'
    )

AWS_ACCESS_KEY_ID = os.getenv('AWS_ACCESS_KEY_ID', '').strip()
AWS_SECRET_ACCESS_KEY = os.getenv('AWS_SECRET_ACCESS_KEY', '').strip()
AWS_STORAGE_BUCKET_NAME = os.getenv('AWS_STORAGE_BUCKET_NAME', '').strip()
_raw_s3_endpoint = os.getenv('AWS_S3_ENDPOINT_URL', '').strip() or None
AWS_S3_ENDPOINT_URL = normalize_s3_endpoint(_raw_s3_endpoint, AWS_STORAGE_BUCKET_NAME)
AWS_S3_REGION_NAME = infer_s3_region(
    AWS_S3_ENDPOINT_URL,
    os.getenv('AWS_S3_REGION_NAME', 'us-east-1'),
)
AWS_S3_CUSTOM_DOMAIN = normalize_custom_domain(
    os.getenv('AWS_S3_CUSTOM_DOMAIN', '').strip() or None,
    AWS_S3_ENDPOINT_URL,
)
AWS_DEFAULT_ACL = None
AWS_QUERYSTRING_AUTH = True
AWS_S3_FILE_OVERWRITE = True
AWS_S3_OBJECT_PARAMETERS = {'CacheControl': 'max-age=3600'}
AWS_S3_SIGNATURE_VERSION = os.getenv('AWS_S3_SIGNATURE_VERSION', 's3v4').strip() or 's3v4'
# path = /bucket/key (MinIO and custom endpoints); virtual = bucket.s3.region.amazonaws.com/key
AWS_S3_ADDRESSING_STYLE = infer_addressing_style(
    AWS_S3_ENDPOINT_URL,
    os.getenv('AWS_S3_ADDRESSING_STYLE', ''),
)
if AWS_S3_ADDRESSING_STYLE not in {'path', 'virtual', 'auto'}:
    raise ImproperlyConfigured(
        f'AWS_S3_ADDRESSING_STYLE must be path, virtual, or auto. Got: {AWS_S3_ADDRESSING_STYLE!r}'
    )
# Prefix inside the bucket for all Shellui objects (keeps multi-tenant keys tidy).
STORAGE_KEY_PREFIX = os.getenv('STORAGE_KEY_PREFIX', 'shellui').strip().strip('/')

if STORAGE_BACKEND == 's3':
    if not AWS_STORAGE_BUCKET_NAME:
        raise ImproperlyConfigured(
            'STORAGE_BACKEND=s3 requires AWS_STORAGE_BUCKET_NAME '
            '(and usually AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY).'
        )
    _default_storage = {
        'BACKEND': 'storages.backends.s3.S3Storage',
        'OPTIONS': {
            'bucket_name': AWS_STORAGE_BUCKET_NAME,
            'region_name': AWS_S3_REGION_NAME,
            'access_key': AWS_ACCESS_KEY_ID or None,
            'secret_key': AWS_SECRET_ACCESS_KEY or None,
            'endpoint_url': AWS_S3_ENDPOINT_URL,
            'custom_domain': AWS_S3_CUSTOM_DOMAIN,
            'addressing_style': AWS_S3_ADDRESSING_STYLE,
            'default_acl': None,
            'querystring_auth': True,
            'file_overwrite': True,
            'signature_version': AWS_S3_SIGNATURE_VERSION,
        },
    }
else:
    _default_storage = {
        'BACKEND': 'django.core.files.storage.FileSystemStorage',
        'OPTIONS': {
            'location': str(MEDIA_ROOT / 'objects'),
            'base_url': f'{MEDIA_URL}objects/',
        },
    }

STORAGES = {
    'default': _default_storage,
    'staticfiles': {
        'BACKEND': 'whitenoise.storage.CompressedStaticFilesStorage',
    },
}

# manage.py test never uses the configured S3 bucket or data/media.
# Blobs go to a temp dir that is deleted when the suite finishes.
TEST_RUNNER = 'config.test_runner.IsolatedMediaDiscoverRunner'

# Authenticated GET streams bytes through Django. Signed URLs (S3) are still
# issued by POST /storage/v1/object/sign/...
SIGNED_URL_EXPIRES = _env_int('SIGNED_URL_EXPIRES', 3600)

# ---------------------------------------------------------------------------
# Identity / JWKS authentication
#
# Prefer a local JWKS document in production (no runtime HTTP to identity):
#   IDENTITY_JWKS_FILE=/app/data/jwks.json
#   IDENTITY_JWKS={"keys":[...]}
# Local/dev can still fetch:
#   IDENTITY_JWKS_URL=http://localhost:8000/.well-known/jwks.json
# ---------------------------------------------------------------------------
def _parse_jwks_document(raw: str, *, source: str) -> dict:
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ImproperlyConfigured(f'{source} is not valid JSON: {exc}') from exc
    if not isinstance(document, dict) or not isinstance(document.get('keys'), list):
        raise ImproperlyConfigured(f'{source} must be a JWKS object with a "keys" array.')
    if not document['keys']:
        raise ImproperlyConfigured(f'{source} has an empty "keys" array.')
    return document


def _load_static_jwks() -> tuple[dict | None, str | None, str | None]:
    """Return (document, source, file_path). source is 'file', 'env', or None."""
    file_path = os.getenv('IDENTITY_JWKS_FILE', '').strip()
    if file_path:
        path = Path(file_path)
        if not path.is_absolute():
            path = BASE_DIR / path
        if not path.is_file():
            raise ImproperlyConfigured(f'IDENTITY_JWKS_FILE not found: {path}')
        return _parse_jwks_document(path.read_text(encoding='utf-8'), source=str(path)), 'file', str(path)

    raw = os.getenv('IDENTITY_JWKS', '').strip()
    if raw:
        return _parse_jwks_document(raw, source='IDENTITY_JWKS'), 'env', None
    return None, None, None


def _resolve_identity_jwks_url() -> str:
    explicit = os.getenv('IDENTITY_JWKS_URL', '').strip()
    if explicit:
        return explicit.rstrip('/')
    base = os.getenv('IDENTITY_SERVICE_URL', '').strip().rstrip('/')
    if base:
        return f'{base}/.well-known/jwks.json'
    return 'http://localhost:8000/.well-known/jwks.json'


IDENTITY_JWKS_DOCUMENT, IDENTITY_JWKS_SOURCE, IDENTITY_JWKS_FILE = _load_static_jwks()
IDENTITY_SERVICE_URL = os.getenv('IDENTITY_SERVICE_URL', '').strip().rstrip('/') or None
if IDENTITY_JWKS_DOCUMENT is not None:
    IDENTITY_JWKS_URL = os.getenv('IDENTITY_JWKS_URL', '').strip().rstrip('/') or None
else:
    IDENTITY_JWKS_URL = _resolve_identity_jwks_url()
    if not IDENTITY_JWKS_URL.startswith(('http://', 'https://')):
        raise ImproperlyConfigured(
            f'IDENTITY_JWKS_URL must be an absolute http(s) URL. Got: {IDENTITY_JWKS_URL!r}\n'
            'Prefer a local document in production:\n'
            '  IDENTITY_JWKS_FILE=/app/data/jwks.json\n'
            '  IDENTITY_JWKS={"keys":[...]}\n'
            'Or a fetch URL for local/dev:\n'
            '  IDENTITY_JWKS_URL=http://localhost:8000/.well-known/jwks.json'
        )
IDENTITY_ISSUER = os.getenv('IDENTITY_ISSUER', '').strip() or None
IDENTITY_AUDIENCE = os.getenv('IDENTITY_AUDIENCE', '').strip() or None
# Path or absolute URL for delegated regional agent authority (Identity internal API).
IDENTITY_MCP_DELEGATED_AUTHORITY_PATH = os.getenv('IDENTITY_MCP_DELEGATED_AUTHORITY_PATH', '').strip() or None
JWKS_CACHE_TTL = _env_int('JWKS_CACHE_TTL', 900)
JWKS_TIMEOUT = _env_float('JWKS_TIMEOUT', 15)
JWKS_RETRIES = _env_int('JWKS_RETRIES', 2)
# Dev-only: verify HS256 tokens signed with identity-service SECRET_KEY when JWKS is empty.
# Refused in production unless ALLOW_JWT_HS256_FALLBACK is explicitly enabled.
JWT_HS256_FALLBACK_SECRET = os.getenv('JWT_HS256_FALLBACK_SECRET', '').strip() or None
ALLOW_JWT_HS256_FALLBACK = os.getenv('ALLOW_JWT_HS256_FALLBACK', '').strip().lower() in {
    '1',
    'true',
    'yes',
    'on',
}
if JWT_HS256_FALLBACK_SECRET and not DEBUG and not ALLOW_JWT_HS256_FALLBACK:
    raise ImproperlyConfigured(
        'JWT_HS256_FALLBACK_SECRET is set but DEBUG is false. '
        'HS256 fallback must not be enabled in production (forged tokens risk). '
        'Unset JWT_HS256_FALLBACK_SECRET, or set DEBUG=true for local use, '
        'or set ALLOW_JWT_HS256_FALLBACK=true only if you fully understand the risk.'
    )
JWT_ALGORITHMS = _env_csv('JWT_ALGORITHMS', ('RS256',))

# ---------------------------------------------------------------------------
# Quotas & upload limits
# ---------------------------------------------------------------------------
DEFAULT_COMPANY_QUOTA_BYTES = _env_bytes('DEFAULT_COMPANY_QUOTA_BYTES', 10 * 1024**3)  # 10 GiB
DEFAULT_USER_QUOTA_BYTES = _env_bytes('DEFAULT_USER_QUOTA_BYTES', 0)  # 0 = no per-user default
MAX_UPLOAD_BYTES = _env_bytes('MAX_UPLOAD_BYTES', 5 * 1024**3)  # 5 GiB hard cap per file
DATA_UPLOAD_MAX_MEMORY_SIZE = _env_bytes('DATA_UPLOAD_MAX_MEMORY_SIZE', 12 * 1024**2)
FILE_UPLOAD_MAX_MEMORY_SIZE = DATA_UPLOAD_MAX_MEMORY_SIZE
STORAGE_APP_DEFAULT_BUCKET_CAP_PERCENT = _env_int('STORAGE_APP_DEFAULT_BUCKET_CAP_PERCENT', 10)
STORAGE_APP_READ_RATE_LIMIT = _env_int('STORAGE_APP_READ_RATE_LIMIT', 120)
STORAGE_APP_WRITE_RATE_LIMIT = _env_int('STORAGE_APP_WRITE_RATE_LIMIT', 60)
STORAGE_APP_RATE_WINDOW_SECONDS = _env_int('STORAGE_APP_RATE_WINDOW_SECONDS', 60)
STORAGE_APP_JSON_MAX_DEPTH = _env_int('STORAGE_APP_JSON_MAX_DEPTH', 32)
STORAGE_APP_MAX_FILE_PATH_LENGTH = _env_int('STORAGE_APP_MAX_FILE_PATH_LENGTH', 512)

# WebDAV (third-party file clients)
WEBDAV_ENABLED = os.getenv('WEBDAV_ENABLED', 'true').strip().lower() in {'1', 'true', 'yes', 'on'}
WEBDAV_PATH_PREFIX = os.getenv('WEBDAV_PATH_PREFIX', '/dav').strip() or '/dav'

# API auth is Bearer JWT (not cookies). Multi-tenant shells call /storage/v1/* from
# unknown browser origins, so permissive CORS is intentional when credentials are off
# (Supabase-style). Token delivery stays strict via identity OAuth redirect allowlist.
# Optional lock-down: CORS_ALLOW_ALL_ORIGINS=false + CORS_ALLOWED_ORIGINS.
CORS_ALLOW_ALL_ORIGINS = _env_bool('CORS_ALLOW_ALL_ORIGINS', True)
CORS_ALLOWED_ORIGINS = [
    'http://localhost:4000',
    'http://127.0.0.1:4000',
    'http://localhost:5174',
    'http://127.0.0.1:5174',
    'http://localhost:5175',
    'http://127.0.0.1:5175',
    'https://admin.shellui.com',
]
for _origin in os.getenv('CORS_ALLOWED_ORIGINS', '').split(','):
    _origin = _origin.strip()
    if _origin and _origin not in CORS_ALLOWED_ORIGINS:
        CORS_ALLOWED_ORIGINS.append(_origin)

CORS_ALLOW_CREDENTIALS = _env_bool('CORS_ALLOW_CREDENTIALS', False)

if CORS_ALLOW_ALL_ORIGINS and CORS_ALLOW_CREDENTIALS:
    raise ImproperlyConfigured(
        'CORS_ALLOW_ALL_ORIGINS=true with CORS_ALLOW_CREDENTIALS=true is unsafe — '
        'use explicit CORS_ALLOWED_ORIGINS when credentials are enabled.'
    )
# Public HTTPS origins (admin.shellui.com) calling http://localhost:8001.
# Browsers send Access-Control-Request-Private-Network on the OPTIONS preflight.
CORS_ALLOW_PRIVATE_NETWORK = os.getenv(
    'CORS_ALLOW_PRIVATE_NETWORK', 'true'
).strip().lower() in {'1', 'true', 'yes', 'on'}
CORS_ALLOW_HEADERS = list(
    {
        'accept',
        'accept-encoding',
        'authorization',
        'content-type',
        'dnt',
        'origin',
        'user-agent',
        'x-csrftoken',
        'x-requested-with',
        'x-upsert',
        'x-metadata',
        'cache-control',
        'apikey',
        'x-client-info',
        'x-request-id',
    }
)
CORS_EXPOSE_HEADERS = ['X-Request-ID']

# HTTPS / cookie hardening (production defaults; override via env for local HTTP).
SECURE_SSL_REDIRECT = _env_bool('SECURE_SSL_REDIRECT', not DEBUG)
SECURE_HSTS_SECONDS = _env_int('SECURE_HSTS_SECONDS', 31536000 if not DEBUG else 0)
SECURE_HSTS_INCLUDE_SUBDOMAINS = _env_bool('SECURE_HSTS_INCLUDE_SUBDOMAINS', not DEBUG)
SECURE_HSTS_PRELOAD = _env_bool('SECURE_HSTS_PRELOAD', False)
SESSION_COOKIE_SECURE = _env_bool('SESSION_COOKIE_SECURE', not DEBUG)
CSRF_COOKIE_SECURE = _env_bool('CSRF_COOKIE_SECURE', not DEBUG)
# __Host- names are host-only. Browsers drop them when a Domain attribute is set,
# and they require Secure plus Path=/. Use them only on the secure cookies.
SESSION_COOKIE_NAME = '__Host-sessionid' if SESSION_COOKIE_SECURE else 'sessionid'
CSRF_COOKIE_NAME = '__Host-csrftoken' if CSRF_COOKIE_SECURE else 'csrftoken'
CSRF_COOKIE_HTTPONLY = True
SESSION_COOKIE_DOMAIN = None
CSRF_COOKIE_DOMAIN = None
SESSION_COOKIE_PATH = '/'
CSRF_COOKIE_PATH = '/'

# Django admin exposes cross-tenant data — disable on internet-facing API pods when
# operators use a separate admin ingress with MFA / network restrictions.
DJANGO_ADMIN_ENABLED = _env_bool('DJANGO_ADMIN_ENABLED', True)

# Shellui Actions (outbound webhooks)
ACTIONS_WEBHOOK_TIMEOUT_SECONDS = _env_float('ACTIONS_WEBHOOK_TIMEOUT_SECONDS', 5.0)
ACTIONS_OUTBOX_MAX_ATTEMPTS = _env_int('ACTIONS_OUTBOX_MAX_ATTEMPTS', 8)
ACTIONS_WEBHOOK_ALLOW_PRIVATE = _env_bool('ACTIONS_WEBHOOK_ALLOW_PRIVATE', False)
ACTIONS_WEBHOOK_RETRY_LEASE_SECONDS = _env_int('ACTIONS_WEBHOOK_RETRY_LEASE_SECONDS', 120)
ACTIONS_WEBHOOK_DISPATCH_WORKERS = _env_int('ACTIONS_WEBHOOK_DISPATCH_WORKERS', 4)
ACTIONS_WEBHOOK_SYNC_DELIVERY = _env_bool('ACTIONS_WEBHOOK_SYNC_DELIVERY', False)
# Days kept in the event log and webhook delivery history; `manage.py purge_expired_data` deletes older rows.
EVENT_LOG_RETENTION_DAYS = _env_int('EVENT_LOG_RETENTION_DAYS', 7)

# Email notifications. Empty EMAIL_SERVICE_API_KEY disables forwarding (uploads still succeed).
# EMAIL_SERVICE_URL is an origin; callers append /api/v1/events.
EMAIL_SERVICE_URL = (
    os.getenv('EMAIL_SERVICE_URL', 'https://email.shellui.com').strip().rstrip('/')
    or 'https://email.shellui.com'
)
EMAIL_SERVICE_API_KEY = os.getenv('EMAIL_SERVICE_API_KEY', '').strip()
# Private and loopback EMAIL_SERVICE_URL values are refused unless this is true.
EMAIL_SERVICE_ALLOW_PRIVATE = _env_bool('EMAIL_SERVICE_ALLOW_PRIVATE', False)
if EMAIL_SERVICE_API_KEY:
    if not EMAIL_SERVICE_API_KEY.startswith('esk_'):
        raise ImproperlyConfigured(
            'EMAIL_SERVICE_API_KEY must be an email-service key with the esk_ prefix.'
        )
    if not EMAIL_SERVICE_URL.startswith(('http://', 'https://')):
        raise ImproperlyConfigured(
            'EMAIL_SERVICE_URL must be an absolute http(s) origin '
            '(no path). storage-service appends /api/v1/events. '
            f'Got: {EMAIL_SERVICE_URL!r}'
        )

if not DEBUG:
    _production_config_errors = []
    if not IDENTITY_ISSUER:
        _production_config_errors.append(
            'IDENTITY_ISSUER is required when DEBUG=false. '
            'Set to identity-service JWT_ISSUER (identity 0.5.0+), '
            'e.g. https://id.shellui.com.'
        )
    if not IDENTITY_AUDIENCE:
        _production_config_errors.append(
            'IDENTITY_AUDIENCE is required when DEBUG=false. '
            'Set to identity-service JWT_AUDIENCE (identity 0.5.0+), typically shellui.'
        )
    # Length and variety only: the value itself is never printed.
    if (
        len(SECRET_KEY) < 50
        or len(set(SECRET_KEY)) < 5
        or SECRET_KEY.startswith('django-insecure-')
    ):
        _production_config_errors.append(
            'SECRET_KEY is shorter than 50 characters or a placeholder when DEBUG=false. '
            'Generate one with: python manage.py generate_env'
        )
    if _production_config_errors:
        raise ImproperlyConfigured('\n'.join(_production_config_errors))

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'filters': {
        'request_id': {
            '()': 'config.request_context.RequestIdFilter',
        },
        'redact_email_service_api_key': {
            '()': 'apps.actions.email_service.RedactEmailServiceApiKeyFilter',
        },
        'redact_access_secrets': {
            '()': 'config.access_log.RedactAccessLogFilter',
        },
    },
    'formatters': {
        'console': {
            '()': 'apps.actions.email_service.RedactEmailServiceApiKeyFormatter',
            'format': '{asctime} {levelname} [{name}] [req={request_id}] trace_id={trace_id} span_id={span_id} {message}',
            'style': '{',
            'datefmt': '%Y-%m-%d %H:%M:%S',
        },
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'console',
            'filters': ['request_id', 'redact_email_service_api_key'],
        },
    },
    'root': {
        'handlers': ['console'],
        'level': LOG_LEVEL,
        'filters': ['redact_email_service_api_key'],
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'django.request': {
            'handlers': ['console'],
            'level': 'WARNING',
            'propagate': False,
        },
        'django.server': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'apps': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False,
            'filters': ['redact_email_service_api_key'],
        },
        'config': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False,
        },
        'gunicorn.error': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'gunicorn.access': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
            'filters': ['redact_access_secrets'],
        },
        # Celery's own DEBUG output is internals only, so it stops at INFO.
        'celery': {
            'handlers': ['console'],
            'level': 'INFO' if LOG_LEVEL == 'DEBUG' else LOG_LEVEL,
            'propagate': False,
        },
        # "Task received" and "Task succeeded" lines every minute are noise. Failures
        # are still logged as errors. LOG_LEVEL=DEBUG shows them.
        'celery.app.trace': {
            'handlers': ['console'],
            'level': 'INFO' if LOG_LEVEL == 'DEBUG' else 'WARNING',
            'propagate': False,
        },
        'celery.worker.strategy': {
            'handlers': ['console'],
            'level': 'INFO' if LOG_LEVEL == 'DEBUG' else 'WARNING',
            'propagate': False,
        },
    },
}

SENTRY_DSN = os.getenv('SENTRY_DSN', '').strip()
SENTRY_ENVIRONMENT = os.getenv('SENTRY_ENVIRONMENT', '').strip() or (
    'development' if DEBUG else 'production'
)
SENTRY_RELEASE = os.getenv('SENTRY_RELEASE', '').strip() or VERSION
SENTRY_TRACES_SAMPLE_RATE = _env_float('SENTRY_TRACES_SAMPLE_RATE', 0.0)

if SENTRY_DSN:
    import sentry_sdk
    from sentry_sdk.integrations.celery import CeleryIntegration
    from sentry_sdk.integrations.django import DjangoIntegration
    from sentry_sdk.integrations.logging import LoggingIntegration

    from config.sentry_scrub import scrub_sentry_event

    sentry_sdk.init(
        dsn=SENTRY_DSN,
        integrations=[
            DjangoIntegration(),
            CeleryIntegration(),
            LoggingIntegration(level=logging.INFO, event_level=logging.ERROR),
        ],
        environment=SENTRY_ENVIRONMENT,
        release=SENTRY_RELEASE,
        traces_sample_rate=SENTRY_TRACES_SAMPLE_RATE,
        send_default_pii=False,
        include_local_variables=False,
        max_request_body_size='never',
        before_send=scrub_sentry_event,
        attach_stacktrace=True,
    )

# Company deletion (apps/actions/company_deletion.py): removes a deleted company's files first.
COMPANY_DELETION_BLOB_HOOK = 'apps.storage.company_deletion.delete_company_files'

# A failing log call must never print its arguments (headers, tokens) to stderr.
logging.raiseExceptions = False

# RS256 key this service signs internal MCP assertions to Identity with (config/service_signing.py).
# Identity trusts it from STORAGE_SERVICE_ISSUER and reads the public key at /.well-known/jwks.json.
from config.service_signing import read_signing_pem  # noqa: E402

MCP_SIGNING_KEY_PEM = read_signing_pem(
    value=os.getenv('STORAGE_SERVICE_SIGNING_KEY', ''),
    file_path=os.getenv('STORAGE_SERVICE_SIGNING_KEY_FILE', '').strip(),
    base_dir=BASE_DIR,
)
MCP_SIGNING_ISSUER = os.getenv('STORAGE_SERVICE_ISSUER', '').strip().rstrip('/')

# Public origin of this service. Agent tokens must target {STORAGE_PUBLIC_URL}/mcp (RFC 8707), even when
# the ai gateway reaches /mcp on an internal host. Empty falls back to the request host (ALLOWED_HOSTS).
STORAGE_PUBLIC_URL = os.getenv('STORAGE_PUBLIC_URL', '').strip().rstrip('/')
