# syntax=docker/dockerfile:1
FROM node:26-bookworm-slim AS frontend

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY assets ./assets
COPY templates ./templates
RUN npm run build:css

# Local Shellui dev stack: deps in /opt/venv, source bind-mounted at /app.
FROM python:3.14.10-slim AS dev

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /uvx /bin/

COPY pyproject.toml uv.lock /app/
RUN uv sync --frozen --no-dev --no-install-project

COPY tools/docker-dev.sh /app/tools/docker-dev.sh
RUN chmod +x /app/tools/docker-dev.sh

EXPOSE 8000

ENTRYPOINT ["/app/tools/docker-dev.sh"]

FROM python:3.14.10-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    SQLITE_PATH=/app/data/db.sqlite3 \
    MEDIA_ROOT=/app/data/media \
    DEBUG=false \
    STORAGE_BACKEND=filesystem

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    util-linux \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /uvx /bin/

COPY pyproject.toml uv.lock /app/
RUN uv sync --frozen --no-dev --no-install-project

COPY . /app
COPY --from=frontend /app/static/css/site.css /app/static/css/site.css

RUN DEBUG=true \
    SECRET_KEY=build-only-not-for-runtime \
    STORAGE_BACKEND=filesystem \
    IDENTITY_JWKS_URL=http://localhost:8000/.well-known/jwks.json \
    uv run python manage.py collectstatic --noinput --skip-checks

# The entrypoint starts as root only so it can chown the data directory, then
# setpriv drops to appuser before gunicorn, the Celery worker, and Celery beat.
# USER is omitted on purpose: a blanket USER appuser breaks existing Coolify
# volumes that are still root-owned. Trivy DS-0002 stays a known exception
# until that volume can be owned without a root helper.
RUN useradd --create-home --shell /bin/bash appuser \
    && chown -R appuser:appuser /app \
    && chmod +x /app/tools/docker-entrypoint.sh

ENV PATH="/app/.venv/bin:$PATH"

VOLUME ["/app/data"]

EXPOSE 8000

# Liveness only (no DB or Redis). Passes in worker mode. See tools/healthcheck.py.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=5s --retries=3 \
  CMD ["python", "/app/tools/healthcheck.py"]

ENTRYPOINT ["/app/tools/docker-entrypoint.sh"]
