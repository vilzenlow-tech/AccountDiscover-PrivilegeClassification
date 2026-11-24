# Sign-in Throttling and Timed Lockout (Blocker B3) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Password sign-in gets the same per-IP budget passkey sign-in already has, and repeated failures lock an account for 15 minutes instead of deactivating it.

**Architecture:** Generalise the existing atomic per-IP minute budget (`throttle_login_options`, stored in `authentication_rate_limits`) into a scoped `throttle_sign_in` and call it first in `POST /auth/login`. Replace `user.is_active = False` after 10 failures with a `users.locked_until` timestamp. Admin reactivation clears it.

**Tech Stack:** FastAPI, SQLAlchemy 2, Alembic, pytest.

**Spec:** `docs/PRODUCTION_READINESS_2026-08-14.md` §2 B3. Decision taken 2026-11-24: a 15-minute timed lock replaces deactivation.

**Order:** Plan 3 of 4. Requires `2026-11-24-merge-lifecycle-branch.md` (the new migration chains after `0021`). Independent of plans 2 and 4.

## Global Constraints

- Budget per IP per minute: `settings.rate_limit_login_per_min` (`APP_RATE_LIMIT_LOGIN_PER_MIN`, default `5`). Throttled response: HTTP `429`, `detail = "Too many sign-in attempts. Try again in a minute."`, header `Retry-After: 60`. This is the same copy passkeys use today.
- Lockout: after `_MAX_FAILED_ATTEMPTS = 10` consecutive failures, set `locked_until = now + timedelta(minutes=15)`.
- A locked account answers exactly like a wrong password: `401 "Invalid credentials"`, with no password check result revealed. The audit log records `auth.login.locked`.
- Client IP is `request.client.host` only. Uvicorn's `--proxy-headers --forwarded-allow-ips` (docker-compose) already makes that the real client. Never read `X-Forwarded-For` in app code.
- Store no raw IPs: keys stay HMAC'd as in `throttle_login_options`.
- Time control in tests: add dev dependency `time-machine>=2.14` to `backend/pyproject.toml` in Task 1. The `freezer` fixture below is a local `conftest.py` wrapper around `time_machine.travel(..., tick=False)` that exposes `.tick(seconds_or_timedelta)`.

## Review Focus

- Many users behind one corporate NAT share an IP. The default budget of 5 per minute is global per IP, so state the trade-off and the setting name in `docs/` admin guidance.
- Attempts for emails that don't exist must use the budget too, or the throttle can be dodged by spraying unknown accounts.
- A correct password during the lock window still fails, and it does not reset the counter.
- The lock expires on its own: the first attempt after `locked_until` behaves normally.
- An admin re-enabling a user (`PATCH /users/{id}/status`) also clears `locked_until`.

---

### Task 1: Per-IP budget on password sign-in

**Files:**
- Modify: `backend/app/services/authentication.py:167` (`throttle_login_options`)
- Modify: `backend/app/api/v1/passkeys.py:48,246`
- Modify: `backend/app/api/v1/auth.py` (`login`)
- Test: `backend/tests/test_login_throttling.py` (new); existing `backend/tests/test_passkey_auth.py:211` must still pass

**Interfaces:**
- Produces: `throttle_sign_in(db: Session, client_ip: str, scope: Literal["passkey", "password"]) -> None`, which raises `HTTPException(429)` when over budget. HMAC key material: `f"{scope}:{client_ip}:{window}"`. `throttle_login_options` is removed, and `passkeys.py` calls `throttle_sign_in(db, ip, "passkey")`.

- [ ] **Step 1: Write the failing tests**

```python
def test_sixth_password_attempt_in_a_minute_is_throttled(client):
    for _ in range(5):
        assert login(client, "admin@local", "wrong").status_code == 401
    r = login(client, "admin@local", "wrong")
    assert r.status_code == 429 and r.headers["Retry-After"] == "60"

def test_unknown_emails_spend_the_same_budget(client):
    for i in range(5):
        login(client, f"nobody{i}@local", "x")
    assert login(client, "admin@local", "ChangeMe!123").status_code == 429

def test_password_and_passkey_budgets_are_separate(client):
    exhaust_password_budget(client)
    assert passkey_options(client, "admin@local").status_code != 429

def test_next_minute_resets_budget(client, freezer):
    exhaust_password_budget(client); freezer.tick(60)
    assert login(client, "admin@local", "ChangeMe!123").status_code == 200
```

- [ ] **Step 2: Run them to see them fail**

Run: `… pytest -q backend/tests/test_login_throttling.py`
Expected: FAIL (no 429 on `/auth/login`).

- [ ] **Step 3: Implement**

Rename and parameterise the function, then call `throttle_sign_in(db, request.client.host if request.client else "unknown", "password")` as the first line of `login`, before the user lookup.

- [ ] **Step 4: Run the new tests and `test_passkey_auth.py`**

Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/authentication.py backend/app/api/v1/passkeys.py backend/app/api/v1/auth.py backend/tests/test_login_throttling.py backend/tests/conftest.py backend/pyproject.toml backend/uv.lock
git commit -m "fix(auth): throttle password sign-in per client IP"
```

### Task 2: 15-minute timed lock instead of deactivation

**Files:**
- Modify: `backend/app/models/user.py` (add `locked_until`)
- Create: `backend/alembic/versions/0022_user_locked_until.py` (`revision = "0022"`, `down_revision = "0021"`)
- Modify: `backend/app/api/v1/auth.py` (`login`, `_MAX_FAILED_ATTEMPTS` stays `10`)
- Modify: `backend/app/api/v1/users.py:198-210` (status endpoint)
- Test: `backend/tests/test_login_lockout.py` (new); update `backend/tests/test_migration_chain.py` head to `"0022"`

**Interfaces:**
- Produces: `User.locked_until: Mapped[datetime | None]` (timezone-aware, nullable); constant `_LOCK_DURATION = timedelta(minutes=15)` in `auth.py`.

- [ ] **Step 1: Write the failing tests**

```python
def test_tenth_failure_locks_for_15_minutes_not_deactivates(client, db, freezer, user):
    fail_login(client, user, times=10)          # spreads attempts across minutes to stay under the IP budget
    u = refreshed(db, user)
    assert u.is_active is True
    assert u.locked_until == NOW + timedelta(minutes=15)

def test_correct_password_during_lock_gets_generic_401(client, locked_user):
    r = login(client, locked_user.email, CORRECT)
    assert r.status_code == 401 and r.json()["detail"] == "Invalid credentials"

def test_lock_expires_on_its_own(client, locked_user, freezer):
    freezer.tick(timedelta(minutes=15, seconds=1))
    assert login(client, locked_user.email, CORRECT).status_code == 200

def test_admin_reactivation_clears_lock(admin_client, db, locked_user):
    admin_client.patch(f"/api/v1/users/{locked_user.id}/status", json={"is_active": True})
    assert refreshed(db, locked_user).locked_until is None

def test_locked_attempt_is_audited(client, db, locked_user):
    login(client, locked_user.email, CORRECT)
    assert last_audit(db).action == "auth.login.locked"
```

- [ ] **Step 2: Run them to see them fail**

Expected: FAIL (`locked_until` missing; the account is deactivated today).

- [ ] **Step 3: Implement**

Add the column and migration. In `login`: after the throttle and user lookup, if `user.locked_until and user.locked_until > now`, still run the dummy-hash timing path, write `auth.login.locked`, and answer `401 "Invalid credentials"`. On the 10th consecutive failure, set `locked_until = now + _LOCK_DURATION` and reset `failed_login_attempts = 0`, instead of `is_active = False`. On success, reset both. In the status endpoint, clear `locked_until` when `is_active` is set `True`.

- [ ] **Step 4: Run the new tests, the migration chain test and the full backend suite**

Expected: all pass.

- [ ] **Step 5: Document the setting**

In `docs/ADMIN_GUIDE.md`, add the per-IP budget, `APP_RATE_LIMIT_LOGIN_PER_MIN`, the NAT trade-off, and the 15-minute lock.

- [ ] **Step 6: Commit**

```bash
git add backend/app/models/user.py backend/alembic/versions/0022_user_locked_until.py backend/app/api/v1/auth.py backend/app/api/v1/users.py backend/tests/test_login_lockout.py backend/tests/test_migration_chain.py docs/ADMIN_GUIDE.md
git commit -m "fix(auth): lock accounts for 15 minutes instead of deactivating them"
```
