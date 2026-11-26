"""Celery application and beat schedule."""
from __future__ import annotations

from celery import Celery
from celery.schedules import crontab
from celery.signals import worker_init

from app.config import get_settings, validate_startup_settings

settings = get_settings()

celery = Celery(
    "adpct",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["app.workers.tasks"],
)

celery.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    beat_schedule={
        "purge-authentication-activity": {
            "task": "adpct.purge_authentication_activity",
            "schedule": crontab(hour=0, minute=15),
        },
    },
)


@worker_init.connect
def refuse_unsafe_worker_settings(**_kwargs) -> None:
    """Run the API's startup guard in the worker, which resolves secrets too.

    Celery logs and swallows any Exception a signal receiver raises, so a
    refusal becomes SystemExit: the worker then exits instead of starting.
    """
    try:
        validate_startup_settings(get_settings())
    except RuntimeError as exc:
        raise SystemExit(f"adpct worker refused to start: {exc}") from None
