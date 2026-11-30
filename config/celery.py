"""
Celery app for the scheduled jobs (``retry_webhooks`` and ``purge_expired_data``).

The Docker entrypoint starts a Celery worker and a Celery beat process next to
gunicorn, so a self-hosted install needs no cron setup. Redis (``REDIS_URL``) is
the broker. Beat uses the in-memory scheduler (``CELERY_BEAT_SCHEDULER``).
See docs/maintenance-jobs.md.

This module only depends on Django settings named ``CELERY_*`` and
``SCHEDULER_LOCK_PREFIX``, so it can be copied as-is to the other Shellui services.
"""

import os

from celery import Celery
from celery.signals import beat_init, before_task_publish, setup_logging, worker_init

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')

app = Celery('config')
app.config_from_object('django.conf:settings', namespace='CELERY')
app.autodiscover_tasks()


@worker_init.connect
def _telemetry_on_worker(**kwargs):
    """Celery worker (thread pool)."""
    from config.telemetry import setup_telemetry

    setup_telemetry()


@beat_init.connect
def _telemetry_on_beat(**kwargs):
    """Standalone beat. Embedded beat also starts the worker signal above."""
    from config.telemetry import setup_telemetry

    setup_telemetry()


@setup_logging.connect
def _use_django_logging(**kwargs):
    """
    Keep Django's LOGGING (stdout, LOG_LEVEL, request id) in the worker.

    Without a receiver, Celery replaces the root logger level with its own --loglevel.
    """
    import logging.config

    from django.conf import settings

    logging.config.dictConfig(settings.LOGGING)


def _scheduled_task_names() -> set[str]:
    from django.conf import settings

    return {entry['task'] for entry in getattr(settings, 'CELERY_BEAT_SCHEDULE', {}).values()}


@before_task_publish.connect
def _beat_heartbeat(sender=None, **kwargs):
    """
    Store a beat heartbeat in Redis each time a scheduled task is published.

    Beat publishes ``retry_webhooks`` every minute, so the heartbeat tells "beat stopped"
    apart from "worker stopped" (see docs/scheduled-jobs.md#monitoring).
    """
    if sender not in _scheduled_task_names():
        return
    from config.task_lock import record_beat_heartbeat

    record_beat_heartbeat()
