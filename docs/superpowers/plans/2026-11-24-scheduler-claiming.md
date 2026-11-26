# Scheduled Scan Claiming (Blocker B2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A due scheduled scan creates exactly one scan job, however many backend processes run the dispatcher and wherever one of them crashes.

**Architecture:** `process_due_schedules` lists due schedule ids, then claims each one in its own transaction with `SELECT … FOR UPDATE SKIP LOCKED`. Moving the schedule to its next run and creating the job commit together. The Celery dispatch happens only after that commit, and a dispatch failure marks the job failed instead of re-firing the schedule. This copies the pattern the lifecycle branch already uses for report schedules (`_due_report_schedule_claim_statement`, `_claim_and_create_report_run` in `backend/app/services/scheduler.py`).

**Tech Stack:** SQLAlchemy 2, APScheduler, Celery, Postgres 16, pytest.

**Spec:** `docs/PRODUCTION_READINESS_2026-08-14.md` §2 B2.

**Order:** Plan 2 of 4. Requires `2026-11-24-merge-lifecycle-branch.md` (it builds on the merged `scheduler.py`, which has `eligible_asset_ids_for_schedule` and the report claim helpers).

## Global Constraints

- Postgres row locks are the only cross-process guard. Do not add Redis locks or advisory locks.
- The dispatcher interval stays `seconds=30`, `max_instances=1` (`build_scheduler`).
- Concurrency tests run against Postgres via `LIFECYCLE_BACKFILL_TEST_DATABASE_URL`. A skip counts as a failure for this plan.
- Backend test command: as in the merge plan's Global Constraints.

## Review Focus

- Two backend processes reach the same due schedule in the same second: one job, not two.
- The process crashes after committing the job but before `dispatch_job_task.delay` returns: no second job on restart, and the orphaned job is visibly `failed`, not stuck `queued`.
- A schedule disabled, or edited to a later `next_run_at`, between the id listing and the claim is skipped.
- A schedule overdue by several periods (backend down for a day) fires once, not once per missed period.
- `requires_approval` schedules advance without creating a job, exactly as today.

---

### Task 1: Claim each due schedule atomically

**Files:**
- Modify: `backend/app/services/scheduler.py` (`process_due_schedules`)
- Test: `backend/tests/test_scheduler_claiming.py` (new)

**Interfaces:**
- Consumes: `eligible_asset_ids_for_schedule(db, schedule) -> set[uuid.UUID]` (merged lifecycle code); `create_job(db, *, asset_ids, profile_id, triggered_by, triggered_kind, note) -> DiscoveryJob` (`backend/app/services/scan_service.py:149`); `dispatch_job_task.delay(job_id: str)`.
- Produces: `_due_scan_schedule_claim_statement(schedule_id: uuid.UUID, now: datetime) -> Select`; `_claim_and_create_scan_job(schedule_id: uuid.UUID, now: datetime) -> uuid.UUID | None`, which returns the new job id, or `None` when the schedule was already claimed, is no longer due, or needs approval.

- [ ] **Step 1: Write the failing SQLite tests**

```python
def test_due_schedule_creates_one_job_and_advances(db, due_schedule, celery_spy):
    process_due_schedules()
    assert job_count(db, note=f"Scheduled scan: {due_schedule.name}") == 1
    assert refreshed(db, due_schedule).next_run_at > NOW
    assert celery_spy.calls == 1

def test_overdue_by_many_periods_fires_once(db, schedule_due_since(days=1, cron="*/5 * * * *")):
    process_due_schedules()
    assert job_count(db) == 1

def test_requires_approval_advances_without_job(db, approval_schedule):
    process_due_schedules()
    assert job_count(db) == 0 and refreshed(db, approval_schedule).last_run_at is not None

def test_disabled_after_listing_is_skipped(db, due_schedule, monkeypatch):
    disable_between_listing_and_claim(monkeypatch, due_schedule)
    process_due_schedules()
    assert job_count(db) == 0
```

- [ ] **Step 2: Run them to see them fail**

Run: `… pytest -q backend/tests/test_scheduler_claiming.py`
Expected: `test_disabled_after_listing_is_skipped` FAILS (today's loop works on a stale list). Note which others already pass.

- [ ] **Step 3: Implement the claim**

`process_due_schedules` selects only the ids of due schedules (as today's filter, ordered by `next_run_at`), then calls `_claim_and_create_scan_job(id, now)` for each in a fresh `SessionLocal()`. The claim statement re-checks `enabled`, `next_run_at IS NOT NULL`, `next_run_at <= now` with `.with_for_update(skip_locked=True)`. Inside the claim:
1. Set `last_run_at = now` and `next_run_at = _next_run(cron, previous=now)`. Use `previous=now`, not the old `next_run_at`, so an overdue schedule fires once.
2. If `requires_approval`, commit and return `None`.
3. Otherwise create the job and commit both in the same transaction.

- [ ] **Step 4: Run them to see them pass**

Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/scheduler.py backend/tests/test_scheduler_claiming.py
git commit -m "fix(scheduler): claim due scan schedules with SKIP LOCKED"
```

### Task 2: Dispatch only after commit, and fail visibly

**Files:**
- Modify: `backend/app/services/scheduler.py`
- Test: `backend/tests/test_scheduler_claiming.py`, `backend/tests/test_scheduler_claiming_postgres.py` (new, Postgres-gated)

**Interfaces:**
- Consumes: `_claim_and_create_scan_job` (Task 1).
- Produces: `_dispatch_claimed_job(job_id: uuid.UUID) -> None`. On a broker error it sets the `DiscoveryJob`'s `status = JobStatus.failed` and `finished_at = now`, appends `"Scheduled dispatch failed: <exception class name>"` to `notes`, and writes `log_action(db, "scan.schedule.dispatch_failed", subject_type="scan_job", subject_id=str(job_id))`.

- [ ] **Step 1: Write the failing tests**

```python
def test_broker_failure_marks_job_failed_and_does_not_refire(db, due_schedule, monkeypatch):
    monkeypatch.setattr(dispatch_job_task, "delay", raise_(ConnectionError))
    process_due_schedules(); process_due_schedules()
    jobs = all_jobs(db)
    assert len(jobs) == 1 and jobs[0].status == JobStatus.failed

@requires_postgres
def test_two_dispatchers_create_exactly_one_job(pg_session_factory, due_schedule_pg):
    run_concurrently(process_due_schedules, process_due_schedules, barrier_before_claim=True)
    assert job_count_pg() == 1
```

- [ ] **Step 2: Run them to see them fail**

Expected: the broker test FAILS (today the exception escapes, the schedule is not advanced, and the next tick creates a second job). The Postgres test FAILS on the pre-Task-1 code if run first.

- [ ] **Step 3: Implement `_dispatch_claimed_job`**

Called after the claim's commit, outside the claim transaction. Catch `Exception` around `dispatch_job_task.delay(str(job_id))` only.

- [ ] **Step 4: Run the new tests and the full backend suite**

Expected: all pass, Postgres tests not skipped.

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/scheduler.py backend/tests/test_scheduler_claiming*.py
git commit -m "fix(scheduler): dispatch scheduled jobs after commit and fail visibly"
```
