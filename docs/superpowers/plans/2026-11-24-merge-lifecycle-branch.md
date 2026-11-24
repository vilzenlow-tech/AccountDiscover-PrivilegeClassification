# Merge Lifecycle Branch (Blocker B4) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring `codex/account-lifecycle-tracking` (73 commits) into `codex/publish-account-discovery-updates` with one linear Alembic history and every suite green, then make `main` the release line.

**Architecture:** One merge commit resolves the 21 textual conflicts and renumbers the lifecycle migrations after this branch's `0017`. A reconcile script re-stamps databases that were migrated on the lifecycle branch so `alembic upgrade head` works from any starting state. The lifecycle `account_enumeration_complete` contract is carried into `src/discovery-core` so agent-scanned assets get removal detection too.

**Tech Stack:** git 2.51, Alembic, SQLAlchemy 2, pytest, Postgres 16, Vitest 5.

**Spec:** `docs/PRODUCTION_READINESS_2026-08-14.md` §2 B4. Decisions taken 2026-11-24: merge the branch (do not scope it out); release from `main`.

**Order:** Plan 1 of 4. Run before `2026-11-24-scheduler-claiming.md`, `2026-11-24-login-throttling.md` and `2026-11-24-hashicorp-vault.md`.

## Global Constraints

- Never rewrite published history: no rebase or force-push of either branch. Integrate with merge commits only.
- No push to any remote without the repository owner's explicit go-ahead in chat.
- Before starting, the working tree must be clean. `.env.example` has owner edits that agents may not read: ask the owner to commit or stash it; never `git add` it.
- Keep this branch's newer frontend tooling: `vitest ^5.0.2`, `jsdom ^30.1.1`. The lifecycle branch's `vitest ^2.1.9` / `jsdom ^26.1.0` lose.
- Keep the 2026-11-24 restyle (graphite ramp, sentence-case labels, `rule-critical` / `rule-elevated` margin marks) in every conflicted frontend file.
- Backend test command (no Docker): `cd backend && PYTHONPATH=../connector-agent:../src/discovery-core/src APP_ENV=development COLLECTOR_MODE=mock DATABASE_URL=sqlite:////tmp/adpct-merge.db .venv/bin/python -m pytest -q -p no:cacheprovider`
- Postgres-gated tests read `LIFECYCLE_BACKFILL_TEST_DATABASE_URL`; this plan's acceptance requires running them, not skipping them.

## Review Focus

- A database migrated on the lifecycle branch (stamped `0016` = scheduled reporting) must reach head without re-running or dropping lifecycle tables, and without losing its 355 backfilled lifecycle events.
- A database stamped `0014`/`0015`/`0016` on *this* branch has the same revision strings; the reconcile script must tell them apart by schema, never by revision string alone.
- An agent result that omits `account_enumeration_complete` must never mark accounts as removed.
- A collector whose enumeration command fails partway (non-zero exit, timeout) must report `account_enumeration_complete=False`.
- Lifecycle frontend tests written for Vitest 2 must run under Vitest 5 without being skipped.

---

### Task 1: Clean baseline on a merge branch

**Files:**
- Modify: `backend/tests/test_api.py:470-482`
- Commit (already edited, uncommitted): `frontend/src/pages/Auth.tsx`

**Interfaces:**
- Produces: branch `merge/lifecycle-into-publish` from `codex/publish-account-discovery-updates` with an all-green baseline.

- [ ] **Step 1: Commit the pending sign-in button fix**

```bash
git add frontend/src/pages/Auth.tsx
git commit -m "fix(frontend): render sign-in buttons with console styles"
```

- [ ] **Step 2: Fix the stale evidence-guard test**

In `test_live_account_without_scan_evidence_is_rejected`, monkeypatch `app.services.scan_persistence.get_settings` (where the guard now lives, `scan_persistence.py:69`) instead of `app.services.scan_service.get_settings`.

- [ ] **Step 3: Run the backend suite**

Run the Global Constraints backend command. Expected: `333 passed, 2 skipped`.

- [ ] **Step 4: Branch and commit**

```bash
git switch -c merge/lifecycle-into-publish
git add backend/tests/test_api.py
git commit -m "test: patch the evidence guard where it now lives"
```

### Task 2: Merge with conflicts resolved and migrations renumbered

**Files:**
- Conflicted (21): `backend/app/collectors/{_linux_ssh,aix,hpux,mongodb,mssql,mysql,oracle_db,postgresql,redis_db,rhel,solaris}.py`, `backend/app/main.py`, `backend/app/models/__init__.py`, `backend/app/services/{connector_result_ingestion,scan_service}.py`, `backend/app/workers/tasks.py`, `frontend/package.json`, `frontend/package-lock.json`, `frontend/src/components/{AppShell,EnterpriseDesign}.tsx`, `frontend/src/pages/Dashboard.tsx`
- Rename: `backend/alembic/versions/0013a_account_interactive_metadata.py` → `0018_account_interactive_metadata.py`; `0014_account_lifecycle.py` → `0019_account_lifecycle.py`; `0015_lifecycle_backfill.py` → `0020_lifecycle_backfill.py`; `0016_scheduled_reporting.py` → `0021_scheduled_reporting.py`
- Test: `backend/tests/test_migration_chain.py` (new)

**Interfaces:**
- Produces: Alembic revisions `0018`→`0021` with `down_revision` `0017`, `0018`, `0019`, `0020`; single head `0021`.

- [ ] **Step 1: Write the failing chain test**

```python
def test_alembic_has_one_linear_head():
    script = ScriptDirectory.from_config(Config("alembic.ini"))
    assert script.get_heads() == ["0021"]
    revs = [r.revision for r in script.walk_revisions()]
    assert len(revs) == len(set(revs))

def test_lifecycle_revisions_follow_passkey_default():
    script = ScriptDirectory.from_config(Config("alembic.ini"))
    assert script.get_revision("0018").down_revision == "0017"
```

- [ ] **Step 2: Start the merge**

```bash
git merge --no-ff --no-commit codex/account-lifecycle-tracking
```
Expected: 21 conflicts, matching the Files list.

- [ ] **Step 3: Resolve the collector conflicts**

Rule: keep this branch's structure (discovery-core-era code) and port the lifecycle semantics into it. That means `run_result(...)` instead of `run(...)` where the exit status matters, a per-collector `_source_type` and `account_enumeration_probes`, `account_enumeration_complete=True` only on the fully-enumerated success path, and the `selected_probe_keys` dispatch. Take `backend/app/collectors/base.py` from lifecycle for the `CollectionResult.account_enumeration_complete: bool = False` field.

- [ ] **Step 4: Resolve the service, model, task and app conflicts**

Union both sides. `main.py` registers both branches' routers and keeps the lifespan scheduler. `models/__init__.py` imports both sets of models. `tasks.py` keeps both task sets, including `adpct.purge_authentication_activity`. `connector_result_ingestion.py` takes lifecycle's `enumeration_complete = target.get("account_enumeration_complete") is True` and passes it into lifecycle detection. `scan_service.py` keeps the `scan_persistence` split from this branch and calls lifecycle detection from there.

- [ ] **Step 5: Resolve the frontend conflicts**

`package.json`: union of dependencies at this branch's versions. Regenerate the lock with `cd frontend && npm install` rather than hand-merging. `AppShell.tsx`: keep the restyled shell and add lifecycle's three nav items in sentence case: `{ to: '/lifecycle', label: 'Account lifecycle' }`, `{ to: '/expected-accounts', label: 'Expected accounts', permission: 'expected_accounts:view' }`, `{ to: '/report-schedules', label: 'Scheduled reports', permission: 'reports:view' }`. `EnterpriseDesign.tsx` and `Dashboard.tsx`: keep the restyled components, and render lifecycle's dashboard additions inside the new layout using `DataPanel`, `MetricTile` and the margin-rule classes.

- [ ] **Step 6: Renumber the lifecycle migrations**

`git mv` the four files to the names in the Files list. Set `revision`/`down_revision` to `"0018"`/`"0017"`, `"0019"`/`"0018"`, `"0020"`/`"0019"`, `"0021"`/`"0020"`. Update any `depends_on` and every test that references the old ids (`grep -rn '"0013a"\|0014_account_lifecycle\|0015_lifecycle\|0016_scheduled' backend`).

- [ ] **Step 7: Verify the merge builds**

Run: `cd backend && .venv/bin/alembic heads` → `0021 (head)`. Then run the backend command, `PYTHONPATH=connector-agent:src/discovery-core/src:backend APP_ENV=development COLLECTOR_MODE=mock backend/.venv/bin/python -m pytest -q connector-agent/tests tests/discovery`, and `cd frontend && npx tsc --noEmit && npm run build && npx vitest run`. Expected: all pass, `test_migration_chain.py` included, no lifecycle frontend test skipped.

- [ ] **Step 8: Commit the merge**

Stage the resolved files explicitly. Never `git add -A` at the root or in `docs/`, which hold untracked PDFs and generated output.

```bash
git add backend frontend/src frontend/package.json frontend/package-lock.json
git status --short | grep '^??'   # expected: only the owner's pre-existing untracked output (graphify-out/, outputs/, docs/*.pdf …)
git commit -m "merge: account lifecycle tracking into publish line"
```

### Task 3: Enumeration completeness on the agent path

**Files:**
- Modify: `src/discovery-core/src/adpct_discovery/contracts.py` (`CollectionResult`)
- Modify: `src/discovery-core/src/adpct_discovery/serialization.py`
- Modify: each collector in `src/discovery-core/src/adpct_discovery/collectors/` that enumerates accounts
- Test: `tests/discovery/test_enumeration_complete.py` (new), `backend/tests/test_connector_result_ingestion_asset.py`

**Interfaces:**
- Consumes: `CollectionResult.account_enumeration_complete` (backend, Task 2); ingestion reads `target["account_enumeration_complete"] is True`.
- Produces: discovery-core `CollectionResult.account_enumeration_complete: bool = False`, serialized under the key `"account_enumeration_complete"` in each uploaded target.

- [ ] **Step 1: Write the failing tests**

```python
def test_unix_full_enumeration_sets_flag(fake_ssh_ok):
    assert collect_rhel(fake_ssh_ok).account_enumeration_complete is True

def test_unix_enumeration_failure_clears_flag(fake_ssh_getent_exit_2):
    assert collect_rhel(fake_ssh_getent_exit_2).account_enumeration_complete is False

def test_serialized_target_carries_flag():
    assert serialize_result(result_with_flag(True))["account_enumeration_complete"] is True

def test_agent_result_without_flag_never_marks_removed(db, asset_with_account):
    ingest_connector_result(db, agent_result(accounts=[], flag=None))
    assert lifecycle_events(db, kind="removed") == []

def test_agent_result_with_flag_marks_missing_account_removed(db, asset_with_account):
    ingest_connector_result(db, agent_result(accounts=[], flag=True))
    assert [e.account_name for e in lifecycle_events(db, kind="removed")] == ["svc_old"]
```

- [ ] **Step 2: Run them to see them fail**

Run: `PYTHONPATH=connector-agent:src/discovery-core/src:backend APP_ENV=development COLLECTOR_MODE=mock backend/.venv/bin/python -m pytest -q tests/discovery/test_enumeration_complete.py backend/tests/test_connector_result_ingestion_asset.py`
Expected: FAIL (`account_enumeration_complete` missing).

- [ ] **Step 3: Implement**

Add the field (default `False`). Set it `True` only where the enumeration command returned exit 0 and its output parsed fully. Emit it in `serialization.py`.

- [ ] **Step 4: Run them to see them pass, then the full suites**

Expected: PASS, plus the Task 2 Step 7 suites still green.

- [ ] **Step 5: Commit**

```bash
git add src/discovery-core tests/discovery backend/tests/test_connector_result_ingestion_asset.py
git commit -m "feat(discovery-core): report account enumeration completeness to lifecycle"
```

### Task 4: Databases migrated on either branch reach the merged head

**Files:**
- Create: `backend/app/cli/__init__.py` (empty), `backend/app/cli/reconcile_alembic_revision.py`
- Modify: `backend/alembic/versions/0018_*.py` … `0021_*.py` (existence guards)
- Modify: `Makefile` (new `migrate` target), `README.md:185` (production setup step 6)
- Test: `backend/tests/test_migration_reconcile_postgres.py` (new, Postgres-gated via `LIFECYCLE_BACKFILL_TEST_DATABASE_URL`)

**Interfaces:**
- Produces: `reconcile_revision(connection) -> str | None`, which returns the revision it stamped or `None` when nothing changed. CLI: `python -m app.cli.reconcile_alembic_revision`. Migrations are run by hand today (README step 6 `alembic upgrade head`; there is no `make migrate`), so this task adds `migrate:` → `docker compose exec backend sh -c "python -m app.cli.reconcile_alembic_revision && alembic upgrade head"` to `Makefile`, and changes README step 6 to run the reconcile command first.

- [ ] **Step 1: Write the failing Postgres tests**

```python
@pytest.mark.parametrize("start", ["fresh", "publish_0017", "lifecycle_0016", "lifecycle_0013a"])
def test_any_starting_database_reaches_head(pg_url, start):
    build_database(pg_url, start)  # helper: checks out the old migration files from git into a temp dir and upgrades
    reconcile_and_upgrade(pg_url)
    assert current_revision(pg_url) == "0021"
    assert {"passkeys", "authentication_activities", "account_lifecycle_events", "report_schedules"} <= tables(pg_url)

def test_lifecycle_backfill_rows_survive(pg_url):
    build_database(pg_url, "lifecycle_0016", seed_backfill_events=355)
    reconcile_and_upgrade(pg_url)
    assert count(pg_url, "account_lifecycle_events") == 355
```

- [ ] **Step 2: Run them to see them fail**

Run with `LIFECYCLE_BACKFILL_TEST_DATABASE_URL` set. Expected: FAIL. Skips count as failure.

- [ ] **Step 3: Implement `reconcile_revision`**

The rules, in order:
- version `0013a` → stamp `0013`.
- version in `{"0014","0015","0016"}` AND table `account_lifecycle_events` exists AND table `passkeys` does not → stamp `0013`.
- otherwise change nothing.

Then make `0018`–`0021` idempotent: skip each `create_table`/`add_column`/index when the object already exists (inspect first). `0020` (backfill) skips when any backfill-origin event already exists.

- [ ] **Step 4: Run them to see them pass**

Expected: 5 passed, 0 skipped.

- [ ] **Step 5: Commit**

```bash
git add backend/app/cli backend/alembic/versions backend/tests/test_migration_reconcile_postgres.py Makefile README.md
git commit -m "feat(migrations): reconcile databases migrated on either branch"
```

### Task 5: Make main the release line

**Files:** none (git only)

- [ ] **Step 1: Confirm main's 3 extra commits are duplicates**

Compare patch ids for each pair (main vs publish): `90ad499`/`357fd25`, `23989b6`/`91d3311`, `4db8d36`/`d2d813e`. For each pair run `git show <a> | git patch-id --stable` and `git show <b> | git patch-id --stable`, under bash.
Expected: equal ids for all three (verified equal on 2026-11-24). If any differs, stop and show the owner.

- [ ] **Step 2: Fast-forward the publish branch to the merge branch**

```bash
git switch codex/publish-account-discovery-updates
git merge --ff-only merge/lifecycle-into-publish
```

- [ ] **Step 3: Merge into main**

```bash
git switch main
git merge --no-ff codex/publish-account-discovery-updates -m "merge: publish line with lifecycle into main"
```
Expected: no conflicts (the duplicates are identical). Run the Task 2 Step 7 suites on `main`; all green.

- [ ] **Step 4: Hand back to the owner**

Report the head commit and test results. Ask before `git push origin main codex/publish-account-discovery-updates`.
