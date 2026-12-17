"""Durable, analysis-only queue. Never sends a response action."""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from threading import Lock
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models import AnalysisJob, AnalysisRequest, Incident
from app.services.auto_analysis import _run_incident_analysis

log = logging.getLogger(__name__)
ACTIVE_STATES = ("queued", "running")
LEASE = timedelta(minutes=15)
_PROCESS_SLOT = Lock()


def now() -> datetime:
    return datetime.now(timezone.utc)


def enqueue(
    db: Session, incident: Incident, initiated_by: str, idempotency_key: str | None = None,
) -> AnalysisJob:
    """Caller holds the incident write lock; the caller commits before launch."""
    key = sha256(f"{incident.id}:{initiated_by}:{idempotency_key}".encode()).hexdigest() if idempotency_key else None
    previous = existing_request(db, incident.id, initiated_by, idempotency_key)
    if previous is not None:
        return previous
    previous = db.scalar(
        select(AnalysisJob)
        .where(AnalysisJob.incident_id == incident.id, AnalysisJob.state.in_(ACTIVE_STATES))
        .order_by(AnalysisJob.id.desc()).limit(1)
    )
    if previous is not None:
        # Remember each retried operator request, not just the first key
        # that queued a job. A subsequent replay must not silently launch.
        if key is not None:
            db.add(AnalysisRequest(key=key, job_id=previous.id))
            db.flush()
        return previous
    job = AnalysisJob(
        incident_id=incident.id, initiated_by=initiated_by, request_key=key,
        incident_status=incident.status, incident_updated_at=incident.updated_at,
    )
    db.add(job)
    db.flush()
    return job


def existing_request(db: Session, incident_id: int, initiated_by: str, key: str | None) -> AnalysisJob | None:
    if key is None:
        return None
    digest = sha256(f"{incident_id}:{initiated_by}:{key}".encode()).hexdigest()
    alias = db.get(AnalysisRequest, digest)
    if alias is not None:
        return db.get(AnalysisJob, alias.job_id)
    return db.scalar(select(AnalysisJob).where(AnalysisJob.request_key == digest))


def latest_job(db: Session, incident_id: int) -> AnalysisJob | None:
    return db.scalar(select(AnalysisJob).where(AnalysisJob.incident_id == incident_id)
                     .order_by(AnalysisJob.id.desc()).limit(1))


def job_info(job: AnalysisJob) -> dict:
    return {"id": job.id, "incident_id": job.incident_id, "state": job.state,
            "analysis_id": job.analysis_id, "error": job.error}


def claim(db: Session, job_id: int) -> str | None:
    started = now()
    token = uuid4().hex
    claimed = db.execute(
        update(AnalysisJob).where(AnalysisJob.id == job_id, AnalysisJob.state == "queued")
        .values(state="running", lease_token=token, started_at=started, lease_until=started + LEASE)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    return token if claimed.rowcount == 1 else None


def expire_interrupted(db: Session) -> None:
    # Never silently replay an inference that might have been started before
    # a crash. A new request can explicitly follow a visible failed job.
    ended = now()
    db.execute(
        update(AnalysisJob).where(
            AnalysisJob.state == "running", AnalysisJob.lease_until < ended,
        ).values(state="failed", finished_at=ended,
                 error="Обработка прервана. Запустите анализ снова при необходимости.")
        .execution_options(synchronize_session=False)
    )
    db.commit()


def _finish(db: Session, job_id: int, token: str, analysis_id: int | None, error: str | None) -> None:
    result = db.execute(
        update(AnalysisJob).where(
            AnalysisJob.id == job_id, AnalysisJob.state == "running",
            AnalysisJob.lease_token == token,
        ).values(state="failed" if error else "completed", analysis_id=analysis_id,
                 error=error, finished_at=now())
        .execution_options(synchronize_session=False)
    )
    if result.rowcount == 1:
        db.commit()  # Analysis, audit and the completed job are one transaction.
    else:
        db.rollback()  # A stale worker cannot publish a later result.


async def process_job(job_id: int) -> None:
    # Accumulate bursts in the DB queue, not in running in-process tasks
    # waiting on the same model. Claims are still atomic across processes.
    if not _PROCESS_SLOT.acquire(blocking=False):
        return
    try:
        await _process_claimed_job(job_id)
    finally:
        _PROCESS_SLOT.release()


async def _process_claimed_job(job_id: int) -> None:
    from app.db import SessionLocal

    with SessionLocal() as db:
        token = claim(db, job_id)
        if token is None:
            return
        try:
            job = db.get(AnalysisJob, job_id)
            incident_id, initiated = job.incident_id, job.initiated_by
            epoch = (job.incident_status, job.incident_updated_at)
            incident = db.get(Incident, incident_id)
            if incident is None:
                _finish(db, job_id, token, None, "Инцидент недоступен.")
                return
            result = await _run_incident_analysis(db, incident, initiated_by=initiated,
                                                  expected_status_epoch=epoch)
            if result.get("skipped"):
                _finish(db, job_id, token, None,
                        "Инцидент изменился во время ожидания или анализа. Результат не применён.")
                return
            if result.get("error"):
                message = (
                    "Некорректная структура ответа модели. Результат не применён."
                    if result.get("error_code") == "invalid_model_response"
                    else "Не удалось получить ответ от сервиса модели."
                )
                _finish(db, job_id, token, None, message)
                return
            _finish(db, job_id, token, result["analysis_id"], None)
        except Exception:
            db.rollback()
            log.exception("analysis job %s failed", job_id)
            _finish(db, job_id, token, None, "Анализ завершился ошибкой.")


async def analysis_worker() -> None:
    """Pick up committed queued work even if the submitting request vanished."""
    from app.db import SessionLocal

    while True:
        try:
            with SessionLocal() as db:
                expire_interrupted(db)
                job_id = db.scalar(select(AnalysisJob.id).where(AnalysisJob.state == "queued")
                                   .order_by(AnalysisJob.id).limit(1))
            if job_id is not None:
                await process_job(job_id)
        except Exception:
            log.exception("analysis queue poll failed")
        await asyncio.sleep(2)
