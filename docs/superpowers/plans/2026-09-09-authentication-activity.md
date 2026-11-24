# Authentication Activity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show each user a privacy-minimized, 90-day history of successful sign-ins and flag changed browser/network environments.

**Architecture:** A new `AuthenticationActivity` model keeps one event per successful password or passkey login. The service derives a non-reversible, user-scoped HMAC environment identifier and a human-readable browser/OS label; only the label and new-environment result leave the server. The existing authentication policy controls retention, and Celery Beat performs daily deletion.

**Tech Stack:** FastAPI, SQLAlchemy, Alembic, Celery Beat, React, TypeScript, Tailwind.

**Spec:** `docs/superpowers/specs/2026-09-09-authentication-activity-design.md`

## Global Constraints

- Retain activity for 90 days by default; administrators may set 1 through 365 days.
- Never persist raw IP addresses, full user-agent values, or a browser fingerprint in authentication activity.
- The first activity event is not marked as a new environment.
- Do not add passkey transport, attestation, or device-storage metadata.
- Keep successful-login audit logging unchanged.

---

### Task 1: Persist activity and retention policy

**Files:**
- Modify: `backend/app/models/authentication.py`
- Modify: `backend/app/models/__init__.py`
- Create: `backend/alembic/versions/0015_authentication_activity.py`
- Test: `backend/tests/test_passkey_auth.py`

**Interfaces:**
- Produces: `AuthenticationActivity(user_id, method, passkey_id, environment_hash, browser, operating_system, new_environment, occurred_at)`.
- Produces: `AuthenticationPolicy.activity_retention_days: int`.

- [ ] **Step 1: Write the failing model and policy API tests**

```python
def test_authentication_activity_policy_default_and_validation(setup):
    client, _ = setup
    tokens = login(client)
    assert client.get("/api/v1/settings/authentication", headers=headers(tokens)).json()["activity_retention_days"] == 90
    assert client.put("/api/v1/settings/authentication", headers=headers(tokens), json={"method": "password", "activity_retention_days": 0}).status_code == 422
    assert client.put("/api/v1/settings/authentication", headers=headers(tokens), json={"method": "password", "activity_retention_days": 91}).json()["activity_retention_days"] == 91
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `env APP_ENV=test .venv/bin/python -m pytest backend/tests/test_passkey_auth.py::test_authentication_activity_policy_default_and_validation -q`

Expected: FAIL because the policy response has no `activity_retention_days` and the request schema does not accept it.

- [ ] **Step 3: Implement the model, migration, and policy validation**

```python
class AuthenticationActivity(Base):
    __tablename__ = "authentication_activities"
    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    passkey_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("passkeys.id", ondelete="SET NULL"), nullable=True)
    environment_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    browser: Mapped[str] = mapped_column(String(80), nullable=False)
    operating_system: Mapped[str] = mapped_column(String(80), nullable=False)
    new_environment: Mapped[bool] = mapped_column(nullable=False, default=False)
    occurred_at: Mapped[datetime] = created_at()
```

Add `activity_retention_days` with a `1 <= value <= 365` Pydantic field, include it in `policy_output`, and create an Alembic migration from revision `0014` that adds the policy column and the table/indexes.

- [ ] **Step 4: Run the focused test to verify it passes**

Run: `env APP_ENV=test .venv/bin/python -m pytest backend/tests/test_passkey_auth.py::test_authentication_activity_policy_default_and_validation -q`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/models/authentication.py backend/app/models/__init__.py backend/alembic/versions/0015_authentication_activity.py backend/app/api/v1/passkeys.py backend/tests/test_passkey_auth.py
git commit -m "feat: persist authentication activity policy"
```

### Task 2: Record and expose privacy-minimized activity

**Files:**
- Modify: `backend/app/services/authentication.py`
- Modify: `backend/app/api/v1/auth.py`
- Modify: `backend/app/api/v1/passkeys.py`
- Test: `backend/tests/test_passkey_auth.py`

**Interfaces:**
- Consumes: `record_authentication_activity(db, user, method, request, passkey_id=None) -> AuthenticationActivity`.
- Produces: `GET /api/v1/auth/activity?limit=50&offset=0` for the current principal.

- [ ] **Step 1: Write the failing activity tests**

```python
def test_activity_marks_changed_environment_but_skips_first(setup):
    client, _ = setup
    first = client.post("/api/v1/auth/login", headers={"user-agent": "Browser A"}, json={"email": "admin@test.local", "password": "TestPass123!"}).json()
    client.post("/api/v1/auth/login", headers={"user-agent": "Browser A"}, json={"email": "admin@test.local", "password": "TestPass123!"})
    client.post("/api/v1/auth/login", headers={"user-agent": "Browser B"}, json={"email": "admin@test.local", "password": "TestPass123!"})
    events = client.get("/api/v1/auth/activity", headers=headers(first)).json()["items"]
    assert [event["new_environment"] for event in events] == [True, False, False]
    assert {event["browser"] for event in events} == {"Browser A", "Browser B"}
    assert all("environment_hash" not in event and "ip" not in event for event in events)

def test_activity_is_limited_to_the_authenticated_user(setup):
    client, _ = setup
    admin = login(client)
    viewer = login(client, "viewer@test.local")
    assert client.get("/api/v1/auth/activity", headers=headers(viewer)).json()["total"] == 1
    assert client.get("/api/v1/auth/activity", headers=headers(admin)).json()["total"] == 1
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `env APP_ENV=test .venv/bin/python -m pytest backend/tests/test_passkey_auth.py -k 'activity_marks or activity_is_limited' -q`

Expected: FAIL because the endpoint and recording service do not exist.

- [ ] **Step 3: Implement environment derivation, recording, and the endpoint**

```python
def record_authentication_activity(db, user, method, request, passkey_id=None):
    browser, operating_system = client_label(request.headers.get("user-agent", ""))
    environment_hash = environment_identity(user.id, request.client.host if request.client else "unknown", request.headers.get("user-agent", ""))
    prior = db.query(AuthenticationActivity).filter_by(user_id=user.id).all()
    activity = AuthenticationActivity(
        user_id=user.id, method=method, passkey_id=passkey_id,
        environment_hash=environment_hash, browser=browser, operating_system=operating_system,
        new_environment=bool(prior) and not any(row.environment_hash == environment_hash for row in prior),
    )
    db.add(activity)
    return activity
```

Normalize IP input with `ipaddress.ip_address`, reducing IPv4 to `/24` and IPv6 to `/56` before HMAC-SHA-256 with `Settings.secret_key`. Label only well-known browser/OS families; fall back to `Unknown browser` and `Unknown operating system`. Call this service immediately before the existing transaction commit on password and passkey success. Return a Pydantic response that omits internal identifiers and data.

- [ ] **Step 4: Run the focused tests to verify they pass**

Run: `env APP_ENV=test .venv/bin/python -m pytest backend/tests/test_passkey_auth.py -k 'activity_marks or activity_is_limited' -q`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/authentication.py backend/app/api/v1/auth.py backend/app/api/v1/passkeys.py backend/tests/test_passkey_auth.py
git commit -m "feat: record sign-in activity"
```

### Task 3: Enforce the configured retention period

**Files:**
- Modify: `backend/app/services/authentication.py`
- Modify: `backend/app/workers/celery_app.py`
- Modify: `backend/app/workers/tasks.py`
- Test: `backend/tests/test_passkey_auth.py`

**Interfaces:**
- Consumes: `purge_expired_authentication_activities(db) -> int`.
- Produces: Celery task `adpct.purge_authentication_activity` scheduled daily.

- [ ] **Step 1: Write the failing retention tests**

```python
def test_activity_endpoint_excludes_rows_past_policy_retention(setup):
    client, factory = setup
    tokens = login(client)
    client.put("/api/v1/settings/authentication", headers=headers(tokens), json={"method": "password", "activity_retention_days": 1})
    with factory() as db:
        event = db.query(AuthenticationActivity).one()
        event.occurred_at = datetime.now(UTC) - timedelta(days=2)
        db.commit()
    assert client.get("/api/v1/auth/activity", headers=headers(tokens)).json()["total"] == 0
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `env APP_ENV=test .venv/bin/python -m pytest backend/tests/test_passkey_auth.py::test_activity_endpoint_excludes_rows_past_policy_retention -q`

Expected: FAIL because expired rows are returned.

- [ ] **Step 3: Implement filtering, deletion, and the daily task**

```python
def purge_expired_authentication_activities(db: Session) -> int:
    retention = policy_retention_days(db)
    cutoff = datetime.now(UTC) - timedelta(days=retention)
    result = db.execute(delete(AuthenticationActivity).where(AuthenticationActivity.occurred_at < cutoff))
    db.commit()
    return result.rowcount or 0

@celery.task(name="adpct.purge_authentication_activity")
def purge_authentication_activity_task() -> dict:
    with SessionLocal() as db:
        return {"deleted": purge_expired_authentication_activities(db)}
```

Set a UTC daily Celery Beat schedule and use the same cutoff in the activity list query. Ensure the cleanup task rolls back on failure and logs the exception without returning a success result.

- [ ] **Step 4: Run the focused test to verify it passes**

Run: `env APP_ENV=test .venv/bin/python -m pytest backend/tests/test_passkey_auth.py::test_activity_endpoint_excludes_rows_past_policy_retention -q`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/authentication.py backend/app/workers/celery_app.py backend/app/workers/tasks.py backend/tests/test_passkey_auth.py
git commit -m "feat: retain authentication activity by policy"
```

### Task 4: Add the retention control and activity view

**Files:**
- Modify: `frontend/src/api/authentication.ts`
- Modify: `frontend/src/pages/settings/AuthenticationSettings.tsx`
- Modify: `frontend/src/pages/settings/Passkeys.tsx`

**Interfaces:**
- Consumes: `AuthenticationPolicy.activity_retention_days` and `AuthenticationActivity[]`.
- Produces: authenticated user controls and display for the backend APIs from Tasks 1–3.

- [ ] **Step 1: Make the backend test suite green before frontend changes**

Run: `env APP_ENV=test .venv/bin/python -m pytest backend/tests/test_passkey_auth.py -q`

Expected: PASS, providing the API contract that the UI consumes.

- [ ] **Step 2: Implement typed client models and the retention input**

```ts
export type AuthenticationPolicy = {
  method: AuthenticationMethod
  passkey_available: boolean
  activity_retention_days: number
  rp_id?: string
  origin?: string
}

export type AuthenticationActivity = {
  id: string
  method: 'password' | 'passkey'
  passkey_name: string | null
  browser: string
  operating_system: string
  new_environment: boolean
  occurred_at: string
}
```

Add a labelled `<input type="number" min={1} max={365}>` to the existing Authentication settings form, include `activity_retention_days` in the update payload, and explain that the value controls the user-visible security history. Fetch `GET /auth/activity` in My Passkeys, present the method, browser/OS label, date, optional passkey name, and an amber `New environment` badge. The badge copy must say it reflects a changed browser or network environment and does not confirm a new physical device.

- [ ] **Step 3: Run the frontend build to verify the contract compiles**

Run: `npm run build`

Expected: exit code 0.

- [ ] **Step 4: Perform a browser smoke test**

Navigate to `/authentication`, set retention to 90, save, then navigate to `/my-passkeys`. Confirm the activity panel renders, contains no IP address or full user-agent string, and explains the new-environment flag.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/api/authentication.ts frontend/src/pages/settings/AuthenticationSettings.tsx frontend/src/pages/settings/Passkeys.tsx
git commit -m "feat: show authentication activity controls"
```

### Task 5: Verify the completed feature

**Files:**
- Modify: no production files expected

- [ ] **Step 1: Run backend tests and linting**

Run: `env APP_ENV=test .venv/bin/python -m pytest -m 'not integration' -q && .venv/bin/ruff check app`

Expected: test suite passes and Ruff reports no violations.

- [ ] **Step 2: Run frontend checks**

Run: `npm run lint && npm run build`

Expected: both commands exit 0.

- [ ] **Step 3: Inspect the change set**

Run: `git diff --check HEAD~4..HEAD && git status --short`

Expected: no whitespace errors; only intentional working-tree changes are present.

- [ ] **Step 4: Commit no further changes**

Do not create a commit unless verification required a code correction; if one was required, commit the exact corrected files with `test: verify authentication activity feature`.
