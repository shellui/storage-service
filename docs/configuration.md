---
description: Environment variables for storage-service, grouped by topic, with the defaults from settings and .env.example.
---

# Configuration

storage-service reads configuration from environment variables. Copy [`.env.example`](../.env.example) to `.env` for local runs. Pass the same keys to Docker, Coolify, or your orchestrator in production.

For the shared Shellui sibling-repo stack (`shellui/shellui/dev/docker-compose.yml`), see [Local dev stack](devstack.md) for host ports, internal URLs, and the `dev` Docker target.

An empty boolean uses the default. `1`, `true`, `yes`, and `on` are true. Any other value, including `false`, is false. Byte sizes accept a bare integer or a `K`, `M`, `G`, or `T` suffix. Each suffix is a multiple of 1024, so `10G` is 10737418240 bytes.

`.env.example` is generated from `config/env_registry.py`, the single list of settings. It keeps only the settings you need active. Optional ones are commented out with the default the code uses. After changing a setting, run `python manage.py generate_env --example > .env.example`. A test fails when the code, the registry, `.env.example` and this page drift apart.

## Generate production settings

`manage.py generate_env` prints every setting production needs, with a fresh `SECRET_KEY`. It runs before Django settings load, so it works with no env, database or Redis:

```bash
python manage.py generate_env --host storage.example.com
python manage.py generate_env --host storage.example.com --optional  # also list optional settings with defaults
```

`--host` fills `ALLOWED_HOSTS` and `CSRF_TRUSTED_ORIGINS`. Replace every `change-me`. The output holds a secret: store it in a secret manager and do not commit it.

## Required to start

`SECRET_KEY` is required in every mode. Django uses it to sign sessions and CSRF tokens. With `DEBUG=false` it must be at least 50 characters and not a placeholder. `generate_env` makes one.

## Required when DEBUG is false

The Docker image sets `DEBUG=false`. Startup fails until these are set:

| Variable | Purpose |
| --- | --- |
| `IDENTITY_ISSUER` | JWT `iss` must match this value |
| `IDENTITY_AUDIENCE` | JWT `aud` must match this value |
| `REDIS_URL` | Shared cache and job broker. The entrypoint exits without it |

Error messages name the missing setting and never print a value.

`JWT_HS256_FALLBACK_SECRET` is refused unless you also set `ALLOW_JWT_HS256_FALLBACK=true`. `CORS_ALLOW_ALL_ORIGINS=true` together with `CORS_ALLOW_CREDENTIALS=true` is also refused.

Pin a JSON Web Key Set (JWKS) with `IDENTITY_JWKS_FILE` or `IDENTITY_JWKS` in production. A URL fetch is allowed at startup, and it is the wrong choice on a host that cannot reach `https://id.shellui.com` from the container. Copy the document from outside the server and restart after identity-service rotates keys. See [JWT and claim trust](authentication.md).

## Runtime

| Variable | Default | Purpose |
| --- | --- | --- |
| `DEBUG` | `false` | Local mode. The image sets `false`. Compose passes the value from `.env`, where the example file sets `true` |
| `TEST_MODE` | `false` | Django test runs set this. Enables connector `_dev_simulation` for tests only. Leave false in production |
| `LOG_LEVEL` | `INFO`, or `DEBUG` when `DEBUG=true` | Python log level |
| `SETUP_TOKEN` | empty | One-time token for the web form that creates the first superuser when `DEBUG=false` |
| `STORAGE_SERVICE_PORT` | `8001` | Host port published by Docker Compose. Gunicorn inside the image listens on 8000 |
| `ALLOWED_HOSTS` | `localhost`, `127.0.0.1` | Comma-separated hostnames, no scheme |
| `CSRF_TRUSTED_ORIGINS` | local dev origins and `https://admin.shellui.com` | Full origins for Django admin form posts |
| `DJANGO_ADMIN_ENABLED` | `true` | `false` removes `/admin/` routes |

## Identity and JWT

| Variable | Default | Purpose |
| --- | --- | --- |
| `IDENTITY_SERVICE_URL` | empty | identity-service origin for server-side HTTP (MCP internal APIs). JWKS defaults to `{url}/.well-known/jwks.json` when no document is pinned |
| `IDENTITY_JWKS_URL` | derived, or `http://localhost:8000/.well-known/jwks.json` | JWKS fetch URL when no document is pinned. In Docker Compose, set this to the internal URL (for example `http://identity:8000/.well-known/jwks.json`) while `IDENTITY_ISSUER` stays the public browser URL |
| `IDENTITY_JWKS_FILE` | empty | Path to a JWKS file. Relative paths are from the repository root. Wins over `IDENTITY_JWKS` |
| `IDENTITY_JWKS` | empty | JWKS JSON in the environment, used when no file is set |
| `IDENTITY_MCP_DELEGATED_AUTHORITY_PATH` | empty | Optional path or absolute URL for Identity live delegated-agent checks. Empty uses `/api/v1/mcp/internal/mcp-agent-delegated-authority` under `IDENTITY_SERVICE_URL` |
| `IDENTITY_ISSUER` | empty | Expected `iss`. Required when `DEBUG=false` |
| `IDENTITY_AUDIENCE` | empty | Expected `aud`. Required when `DEBUG=false` |
| `JWKS_CACHE_TTL` | `900` | Seconds to cache a fetched JWKS document. Unused for a pinned document |
| `JWKS_TIMEOUT` | `15` | Seconds for one JWKS HTTP call |
| `JWKS_RETRIES` | `2` | Extra attempts after a timeout or HTTP 5xx. HTTP 4xx is not retried |
| `STORAGE_PUBLIC_URL` | empty | Public origin of this service. Agent tokens must target `{url}/mcp`, also when the ai gateway calls an internal host. Empty uses the request host |
| `STORAGE_SERVICE_ISSUER` | empty | Public origin of this service, the `iss` of its internal MCP assertions to Identity. Set the same `STORAGE_SERVICE_ISSUER` on Identity. Unset: MCP calls to Identity fail closed |
| `STORAGE_SERVICE_SIGNING_KEY` | empty | RSA private key (PEM, 2048 bits or more) that signs internal MCP assertions (RS256). Public key served at `/.well-known/jwks.json`. Never log or commit it |
| `STORAGE_SERVICE_SIGNING_KEY_FILE` | empty | Path to that PEM instead of the variable. Relative paths are from the repository root. Wins over `STORAGE_SERVICE_SIGNING_KEY` |
| `JWT_ALGORITHMS` | `RS256` | Comma-separated algorithms accepted for RS256 verification |
| `JWT_HS256_FALLBACK_SECRET` | empty | HS256 secret for local identity debug tokens. Set it to the identity `SECRET_KEY` |
| `ALLOW_JWT_HS256_FALLBACK` | `false` | Allow the HS256 secret when `DEBUG=false` |

Issuer and audience checks run only when the matching variable is set. Production always sets both.

## Object storage

| Variable | Default | Purpose |
| --- | --- | --- |
| `STORAGE_BACKEND` | `filesystem` | `filesystem` or `s3` |
| `MEDIA_ROOT` | `data/media`, `/app/data/media` in Docker | Filesystem root. Blobs live under `objects/` |
| `STORAGE_KEY_PREFIX` | `shellui` | Key prefix in front of every blob path |
| `SIGNED_URL_EXPIRES` | `3600` | Maximum signed-URL lifetime in seconds. Client values above this are reduced |

S3 settings apply when `STORAGE_BACKEND=s3`. `AWS_STORAGE_BUCKET_NAME` is required in that mode.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | empty | S3 credentials |
| `AWS_STORAGE_BUCKET_NAME` | empty | Bucket name |
| `AWS_S3_REGION_NAME` | `us-east-1` | Region |
| `AWS_S3_ENDPOINT_URL` | empty | Custom S3 endpoint, scheme and host only. Leave empty for AWS. Private objects are signed against it, so in production it must be a public URL that clients can reach. MinIO in Compose is `http://minio:9000` |
| `AWS_S3_CUSTOM_DOMAIN` | empty | Public host for the bucket, if it differs from the API endpoint. It is never used for private objects: signed URLs always point at the S3 endpoint, with an expiry and the response headers in the signature |
| `AWS_S3_SIGNATURE_VERSION` | `s3v4` | Signature version |
| `AWS_S3_ADDRESSING_STYLE` | inferred | `path` for MinIO, `virtual` for AWS and OVH, or `auto` |

`POST /storage/v1/object/sign/…` returns a cryptographic pre-signed URL on S3. On the filesystem backend it returns a plain `/media/objects/…` path. See [Downloads and signed URLs](downloads.md).

## Quotas and uploads

| Variable | Default | Purpose |
| --- | --- | --- |
| `DEFAULT_COMPANY_QUOTA_BYTES` | `10G` | Company cap applied when the quota row is created |
| `DEFAULT_USER_QUOTA_BYTES` | `0` | Default per-user cap. `0` leaves the per-user cap off |
| `MAX_UPLOAD_BYTES` | `5G` | Hard cap for one upload. The service checks `Content-Length` before reading the body and streams the bytes to storage. A bucket `file_size_limit` cannot raise it. Multipart form uploads may declare up to 1 MiB above the cap for form framing |
| `DATA_UPLOAD_MAX_MEMORY_SIZE` | `12M` | Django in-memory request limit for non-file fields. Upload bytes are streamed to storage and are not held up to `MAX_UPLOAD_BYTES` in the worker |
| `STORAGE_APP_DEFAULT_BUCKET_CAP_PERCENT` | `10` | Default per-app bucket cap as a percent of the company quota when `CompanyQuota.app_max_bucket_bytes` is null |
| `STORAGE_APP_READ_RATE_LIMIT` | `120` | App storage reads per `(company, user, app)` in one window |
| `STORAGE_APP_WRITE_RATE_LIMIT` | `60` | App storage writes per `(company, user, app)` in one window |
| `STORAGE_APP_RATE_WINDOW_SECONDS` | `60` | Rate-limit window for app storage |
| `STORAGE_APP_JSON_MAX_DEPTH` | `32` | Maximum nesting depth of an app JSON document |
| `STORAGE_APP_MAX_FILE_PATH_LENGTH` | `512` | Maximum relative path length for an app file |

Staff and company owners can replace the company and per-user caps over the API. Django admin can edit the per-company app storage limits. See [Quotas](quotas.md) and [App storage](app-storage.md).

## WebDAV

| Variable | Default | Purpose |
| --- | --- | --- |
| `WEBDAV_ENABLED` | `true` | `false` removes the WebDAV routes |
| `WEBDAV_PATH_PREFIX` | `/dav` | URL prefix. Clients use `/dav/{bucket}/…` |

WebDAV uses the same grants, quotas, and upload signals as the REST API. See [WebDAV](clients.md).

## Database

| Variable | Default | Purpose |
| --- | --- | --- |
| `POSTGRES_DATABASE_URL` | empty | PostgreSQL DSN. Unset uses SQLite |
| `SQLITE_PATH` | `db.sqlite3`, `/app/data/db.sqlite3` in Docker | SQLite file |
| `POSTGRES_SSL_REQUIRE` | `true` when `DEBUG=false` | Require TLS to PostgreSQL. Set `false` for a private database without TLS |

## Cache and scheduled jobs

`REDIS_URL` is required when `DEBUG=false`. Redis is the shared cache and the broker for the scheduled jobs. Without it, the container logs `REDIS_URL is required when DEBUG is false` and exits with status 1, and `manage.py check --deploy` reports `authapi.E004`. That check still fails when `SCHEDULER_ENABLED=false` or when only `CELERY_BROKER_URL` is set.

With `DEBUG=true` and `REDIS_URL` unset, each process uses an in-memory cache and the scheduled jobs do not start. `authapi.W001` remains a warning when production still uses that in-memory cache with more than one Gunicorn worker.

```bash
REDIS_URL=redis://redis:6379/0
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `SCHEDULER_ENABLED` | `true` | `false` keeps the Celery worker out of this container |
| `CELERY_BROKER_URL` | `REDIS_URL` | A different Redis for the jobs. Does not replace `REDIS_URL` |
| `CELERY_WORKER_CONCURRENCY` | `2` | Threads in the worker |

Schedules, locks, and the staff API are in [Scheduled jobs](maintenance-jobs.md).

## CORS and HTTPS

| Variable | Default | Purpose |
| --- | --- | --- |
| `CORS_ALLOW_ALL_ORIGINS` | `true` | Allow browser calls from any origin |
| `CORS_ALLOW_CREDENTIALS` | `false` | Must stay `false` while all origins are allowed. That combination refuses to start |
| `CORS_ALLOWED_ORIGINS` | local dev origins, plus extras you append | Used when `CORS_ALLOW_ALL_ORIGINS=false` |
| `CORS_ALLOW_PRIVATE_NETWORK` | `true` | Private Network Access preflight header |
| `SECURE_SSL_REDIRECT` | on when `DEBUG=false` | Redirect HTTP to HTTPS |
| `SECURE_HSTS_SECONDS` | `31536000` when `DEBUG=false`, else `0` | HSTS max-age |
| `SECURE_HSTS_INCLUDE_SUBDOMAINS` | on when `DEBUG=false` | Include subdomains in HSTS |
| `SECURE_HSTS_PRELOAD` | `false` | HSTS preload flag |
| `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE` | on when `DEBUG=false` | Secure attribute on Django admin cookies. A secure cookie is named `__Host-sessionid` or `__Host-csrftoken`, with no Domain. The CSRF cookie is always HttpOnly |

API auth is the Bearer JWT, not a cookie. Permissive CORS is the default for that reason. Where the browser may return after login is the identity-service redirect allowlist, not this CORS list.

## Gunicorn

The image entrypoint runs migrations, `check --deploy`, then Gunicorn. In `web` mode it also starts the Celery worker and beat unless `SCHEDULER_ENABLED=false` or, with `DEBUG=true`, Redis is unset. `worker` mode starts only the scheduler. See [Scheduled jobs](maintenance-jobs.md).

| Variable | Default | Purpose |
| --- | --- | --- |
| `GUNICORN_WORKERS` | `2` | Worker processes |
| `GUNICORN_THREADS` | `2` | Threads per worker |
| `GUNICORN_TIMEOUT` | `120` | Seconds before Gunicorn kills a silent worker. Sized for large uploads |
| `GUNICORN_GRACEFUL_TIMEOUT` | `30` | Seconds a worker gets to finish requests on shutdown |
| `GUNICORN_KEEP_ALIVE` | `75` | Seconds to keep an idle connection open |
| `GUNICORN_MAX_REQUESTS` | `1000` | Requests before a worker restarts |
| `GUNICORN_MAX_REQUESTS_JITTER` | `200` | Random spread added to `GUNICORN_MAX_REQUESTS` |

## Shellui MCP

Shellui MCP exposes tagged OpenAPI operations to agents over `POST /mcp`. See [Shellui MCP](mcp.md). No extra variables are required for a default install.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MCP_RATE_LIMIT_AGENT` | `120` | Per-agent request limit per minute on `POST /mcp` |
## Shellui Actions

Webhooks do not need Redis. These variables tune delivery. The catalog and the admin API are in [Webhooks](actions.md).

| Variable | Default | Purpose |
| --- | --- | --- |
| `ACTIONS_OUTBOX_MAX_ATTEMPTS` | `8` | Attempts before a delivery is dead |
| `ACTIONS_WEBHOOK_TIMEOUT_SECONDS` | `5` | Timeout of one webhook POST |
| `ACTIONS_WEBHOOK_RETRY_LEASE_SECONDS` | `120` | How long one retry run holds a row |
| `ACTIONS_WEBHOOK_DISPATCH_WORKERS` | `4` | Threads used for post-commit delivery |
| `ACTIONS_WEBHOOK_SYNC_DELIVERY` | `false` | Deliver inside the request. Leave `false` outside tests |
| `ACTIONS_WEBHOOK_ALLOW_PRIVATE` | `false` | Allow webhook URLs that resolve to private or loopback addresses. Unset stays off, including when `DEBUG=true` |

Staff can also set **allow private URLs** on one rule. Changing the URL clears that flag unless a superuser sets it again.

## Email notifications

Set `EMAIL_SERVICE_API_KEY` to forward storage events to email-service. An empty key sends nothing. Webhook and email bodies omit sign-in links, tokens, signed URLs, and secret-shaped fields. See [Email notifications](email.md).

| Variable | Default | Purpose |
| --- | --- | --- |
| `EMAIL_SERVICE_URL` | `https://email.shellui.com` | Origin only. storage-service appends `/api/v1/events` |
| `EMAIL_SERVICE_API_KEY` | empty | Service key (`esk_`). Empty disables forwarding |
| `EMAIL_SERVICE_ALLOW_PRIVATE` | `false` | Allow a URL that resolves to a private or loopback address. Set this for an internal email-service URL |

## Event log

| Variable | Default | Purpose |
| --- | --- | --- |
| `EVENT_LOG_RETENTION_DAYS` | `7` | Days to keep event-log rows and finished webhook and email deliveries. Values below 1 are treated as 1 |

`purge_expired_data` deletes older rows every hour inside the container. See [Event log](event-log.md) and [Scheduled jobs](maintenance-jobs.md).

## Error reporting

| Variable | Default | Purpose |
| --- | --- | --- |
| `SENTRY_DSN` | empty | Turns on Sentry. No personal data is attached |
| `SENTRY_ENVIRONMENT` | `development` or `production` from `DEBUG` | Sentry environment tag |
| `SENTRY_RELEASE` | the package version | Sentry release tag |
| `SENTRY_TRACES_SAMPLE_RATE` | `0` | Share of requests traced. `0` reports errors only |

## Django admin sign-in with Shellui

| Variable | Default |
| --- | --- |
| `ADMIN_SSO_CLIENT_ID` | empty |
| `ADMIN_SSO_CLIENT_SECRET` | empty |
| `ADMIN_SSO_ISSUER` | `https://id.shellui.com` |
| `ADMIN_SSO_JWKS` | empty |
| `ADMIN_SSO_REDIRECT_URI` | empty |

With `ADMIN_SSO_CLIENT_ID` and `ADMIN_SSO_CLIENT_SECRET` set, `/admin/` shows **Connect with Shellui** first. Staff sign in on identity with their email, password and authenticator code, and the service checks the RS256 `id_token` (issuer, audience, nonce, `amr` with `otp`, and `is_staff` or `is_superuser`). Users are matched by identity subject. Staff flags follow identity on sign-in. A user turned off by a `staff_revoked` logout stays inactive until an operator sets `is_active`. The username and password form stays below the button for accounts made with `createsuperuser`. Without a client ID only that form is shown.

Register the service on identity as an `OIDC_CLIENTS` entry with `"shellui_staff_admin": true` and the redirect URI `https://<service host>/admin/sso/callback/`. `ADMIN_SSO_ISSUER` is the identity origin, `https://id.shellui.com` by default. `ADMIN_SSO_JWKS` pins its JWKS on one line. Empty fetches `{issuer}/.well-known/jwks.json`. Set `ADMIN_SSO_REDIRECT_URI` in production to the registered callback URL, so it does not depend on the `Host` header or proxy settings. An identity superuser is a superuser here too. Run `migrate`. It creates `shellui_admin_sso_adminssolink` and `shellui_admin_sso_adminssosession`. See `docs/admin-sso.md` in [shellui-django](https://github.com/shellui/django-commons).

## OpenTelemetry

Telemetry is off until `OTEL_EXPORTER_OTLP_ENDPOINT` is set. Traces, metrics, and log fields then export over OTLP/HTTP protobuf. Leave the endpoint empty for local development. Gunicorn, the Celery worker, Celery beat, and management commands all use the same setup. `service.version` is the storage-service package version.

| Variable | Default | Purpose |
| --- | --- | --- |
| `OTEL_SERVICE_NAME` | `storage-service` | `service.name`. Overrides the built-in name |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | empty | Collector base URL, for example `https://signoz.example:4318`. Empty leaves telemetry off |
| `OTEL_EXPORTER_OTLP_HEADERS` | empty | Exporter headers, such as SigNoz basic auth. URL-encode spaces. Do not commit this value |
| `OTEL_RESOURCE_ATTRIBUTES` | empty | Extra resource attributes. Set `deployment.environment` and `cloud.region` here, for example `deployment.environment=production,cloud.region=eu` |

`OTEL_EXPORTER_OTLP_PROTOCOL` can stay unset. The exporter speaks HTTP protobuf. `grpc` is rejected.

A request that storage-service accepts can be followed into outbound `requests` calls (webhooks, email-service) and into Celery tasks. Log lines keep `X-Request-ID` / `[req=…]` and add `trace_id` and `span_id`. Spans can carry `shellui.company_id`, `shellui.user_id`, and, for an agent token, `shellui.agent_id`. When `STORAGE_BACKEND` is `s3`, the request span also carries `shellui.region` from `AWS_S3_REGION_NAME`. Emails, tokens, and object keys are not span attributes.

S3 calls are their own spans: operation and bucket name only.

These gauges replace `shellui_storage_*`. Each point has a `company_id` attribute.

| Was | Instrument | Unit |
| --- | --- | --- |
| `shellui_storage_objects_total` | `shellui.storage.objects` | count |
| `shellui_storage_bytes_total` | `shellui.storage.bytes` | bytes |
| `shellui_storage_buckets_total` | `shellui.storage.buckets` | count |
| `shellui_storage_documents_total` | `shellui.storage.documents` | count |
| `shellui_storage_document_bytes` | `shellui.storage.document.bytes` | bytes |
| `shellui_storage_uploads_24h` | `shellui.storage.uploads.24h` | count |
| `shellui_storage_uploads_7d` | `shellui.storage.uploads.7d` | count |
| `shellui_storage_uploads_30d` | `shellui.storage.uploads.30d` | count |
| `shellui_storage_bytes_7d` | `shellui.storage.bytes.7d` | bytes |
| `shellui_storage_quota_used_bytes` | `shellui.storage.quota.used.bytes` | bytes |
| `shellui_storage_quota_max_bytes` | `shellui.storage.quota.max.bytes` | bytes |

Scheduled-job instruments are in [Scheduled jobs](maintenance-jobs.md). JSON stats stay at `GET /storage/v1/stats`.

## Related

- [Run storage-service](getting-started.md)
- [Security hardening](security.md)
- [PUBLISH.md](../PUBLISH.md)
