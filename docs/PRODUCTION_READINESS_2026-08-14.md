# Production Readiness Assessment — ADPCT

**Date:** 2026-08-14
**Scope:** `codex/publish-account-discovery-updates` (main line) and `codex/account-lifecycle-tracking` (73 commits ahead, unmerged)
**Reviewer lens:** IAM/PAM solution architecture, application security, and operational readiness
**Method:** direct code and configuration inspection, full test execution, live database and container inspection

---

## Verdict

> ### 🔴 Not ready for production.
>
> Four blockers must be closed first. The most severe is that **no enterprise
> secret store is implemented** — every credential used to scan your servers and
> databases can only be held in a local encrypted file whose own source comments
> say never to use it in production.

This is a **capable, unusually well-tested application** with a genuine security
mindset in its design. The blockers are integration and deployment gaps, not
architectural flaws, and all four are closable without redesign. My estimate is
**3–5 weeks** to a defensible production posture.

**Suitable now for:** pilot, UAT, and lab use against non-production targets, or
production use with **read-only, low-privilege scanning accounts** and an accepted
risk registration for the vault gap.

---

## 1. What is genuinely strong

These are not routine, and they matter.

| Strength | Evidence |
|---|---|
| **Test depth** | 873 backend + 239 frontend tests, all passing. Includes Postgres concurrency tests for double-dispatch and stale-worker fencing. |
| **Fail-closed startup guards** | `validate_startup_settings` refuses to boot in production with a weak `APP_SECRET_KEY`, demo mode, demo seeding, mock collectors, or SMTP without TLS. |
| **Mock data cannot masquerade as real** | `COLLECTOR_MODE=mock` is rejected in UAT/staging/production and never writes lifecycle events. |
| **Evidence integrity by design** | Lifecycle events are append-only with frozen classification snapshots, so a historical report cannot silently change its numbers. |
| **Concurrency-safe report pipeline** | `SELECT … FOR UPDATE SKIP LOCKED` claiming, delivery leases, and stale-attempt fencing. |
| **Security headers and TLS config** | HSTS, `X-Frame-Options: DENY`, nosniff, referrer policy; TLS 1.2/1.3 only. |
| **Documentation** | 21 guides covering admin, operations, RBAC, troubleshooting, agent installation. |
| **Dependency reproducibility** | `uv.lock` (492 KB) pins the full transitive tree. |

---

## 2. Blockers — must fix before production

### 🔴 B1. No usable secret store

`app/services/vault.py` defines five providers. **Four of the five raise
`NotImplementedError`:**

| Provider | Status |
|---|---|
| `LocalVaultProvider` | Implemented — Fernet-encrypted JSON at `/app/vault_data/local_vault.json` |
| CyberArk | `raise NotImplementedError` |
| HashiCorp Vault | `raise NotImplementedError` |
| Azure Key Vault | `raise NotImplementedError` |
| AWS Secrets Manager | `raise NotImplementedError` |

So production **must** run `VAULT_PROVIDER=local`, and **nothing prevents it** —
`validate_startup_settings` guards the secret key, demo mode, and collector mode,
but not the vault provider. The local provider's own docstring reads *"Never use
this in production"*, and if `VAULT_LOCAL_FERNET_KEY` is absent it **generates a
random key at startup**, which silently invalidates every stored credential on
restart.

**Why this is the top blocker:** this tool holds the credentials that can enumerate
accounts on every server and database you own. That is a concentrated,
high-value secret store — precisely what an enterprise vault exists to protect.

**Fix:** implement at least one enterprise provider (HashiCorp KV v2 via `hvac` is
the smallest lift — the class is already stubbed with the intended wiring), and add
a startup guard rejecting `vault_provider=local` when `APP_ENV` is production-like.

### 🔴 B2. Scan dispatcher is not safe to run more than one replica

`process_due_schedules` selects due schedules with a plain query and loops — **no
`FOR UPDATE SKIP LOCKED`, no lease, no advisory lock** — while the scheduler runs
in the FastAPI lifespan of every backend process.

Run two backend replicas and **every scheduled scan fires twice**: duplicate jobs,
duplicate load on production targets, duplicate connector-agent work.

Notably, the **report** dispatcher in the same file *is* correctly hardened. The
older scan dispatcher was never brought up to the same standard.

**Fix:** apply the claiming pattern already proven in `_claim_and_create_report_run`.
Until then, pin the backend to exactly one replica and document it as a constraint.

### 🔴 B3. Login rate limiting is configured but never enforced

`APP_RATE_LIMIT_LOGIN_PER_MIN` (default 5) exists in `config.py` and appears
**nowhere else in the codebase**. There is no throttling middleware.

What does exist is account lockout after 10 failed attempts. That blunts
brute force against a single account but leaves **credential stuffing across many
accounts unthrottled**, and lockout is itself a denial-of-service lever — an
unauthenticated attacker can disable every named user. Admin reactivation exists
(`users.py:210`), so recovery is possible but manual.

**Fix:** enforce per-IP throttling on `/auth/login`, or remove the dead setting so
it stops implying protection that is not there.

### 🔴 B4. The main line does not contain the lifecycle feature

73 commits sit unmerged on `codex/account-lifecycle-tracking`. Everything assessed
here as "lifecycle detection" — including the migration fix that makes `0013a`
survive an existing database — is **not on your deployable branch**.

**Fix:** merge, or explicitly scope the first production release to exclude it.

---

## 3. High severity — fix before or immediately after go-live

### 🟠 H1. Coverage reports infrequent scanning as adequate

Verified against your live database: `detection_mode: automatic`, 0 unscheduled —
while **5 Windows and 1 AIX asset** are reached only by a schedule whose cron
(`55 20 28 6 *`) fires **once a year**. The readiness banner shows green.

This is worse than no indicator: a red banner prompts action, a false green stops
someone looking. Plan exists: `docs/superpowers/plans/2026-08-13-cadence-aware-coverage.md`.

### 🟠 H2. Deployment defaults are development-grade

| Item | Current | Risk |
|---|---|---|
| Postgres password | `adpct`, hardcoded in `docker-compose.yml` | Trivial credential |
| TLS certificate | Self-signed, `CN=localhost` | No trust chain; clients must disable verification |
| `pgdata` | Local Docker volume | No backup, snapshot, or restore procedure documented |

`docker-compose.yml` is a development compose file. Production needs managed
Postgres (or at minimum externalised credentials), a CA-issued certificate, and a
documented backup/restore runbook.

### 🟠 H3. No data retention anywhere

`account_lifecycle_events`, `report_runs` (which store **gzipped artifacts in
rows**), `discovery_results_raw`, and `audit_logs` all grow without bound. No
pruning, archival, or partitioning exists.

For a tool whose value is longitudinal evidence, this is a slow-burn operational
failure: storage growth, degrading query performance, and eventually an inability
to meet the 1–7 year audit-retention expectations these records exist to satisfy.

---

## 4. Medium severity

| # | Finding | Impact |
|---|---|---|
| M1 | **Accounts are never deleted.** No deletion path exists anywhere in `app/`. Without the lifecycle branch's `lifecycle_state`, a removed account shows as existing and `enabled` indefinitely. | Inflated inventory; false attestation evidence |
| M2 | **Detection latency equals scan interval.** No real-time signal; an account created and deleted between scans is never observed; no actor attribution. | Documented limitation, but must be stated in any control narrative |
| M3 | **`Account Inventory` is never scheduled.** The hourly-capable profile exists; nothing creates an hourly schedule using it, so the latency benefit is unrealised. | Feature inert |
| M4 | **Postgres-gated tests skip silently.** 15+ tests need `LIFECYCLE_BACKFILL_TEST_DATABASE_URL`; without it the suite reports green having skipped the riskiest migration and locking coverage. | CI false assurance |
| M5 | **Collector tests need `COLLECTOR_MODE=mock`.** Default is `live`, so a plain `pytest` run fails with connection errors that look like defects. | Onboarding friction; masked real failures |
| M6 | **Unauthenticated SMTP permitted outside production-like envs**, and `smtp_use_tls` is only enforced when `APP_ENV` is production-like. | Reports with account data could traverse cleartext in UAT-adjacent setups |

---

## 5. Evidence

| Check | Result |
|---|---|
| Backend suite (SQLite + Postgres, mock collectors) | **873 passed, 2 skipped, 0 failed** |
| Frontend suite | **239 passed** |
| TypeScript typecheck | Exit 0 |
| Frontend production build (Node 20) | Succeeds; pages code-split |
| Migration chain, clean database | `0005 → 0016 (head)` |
| Migration chain, **existing** database | Fails until the `0013a` idempotency fix (fixed on branch) |
| Backfill on live data | 355 events; all historical creations correctly labelled `not_reviewed_backfill` |
| Live estate | 22 assets (13 discovery-enabled); 3 schedules; 6 enabled assets on annual-only coverage |

The 2 skips require live MySQL/MongoDB lab credentials.

---

## 6. Recommended path to production

**Phase 1 — Blockers (2–3 weeks)**
1. Implement HashiCorp (or CyberArk) vault provider; add a startup guard rejecting `local` in production
2. Add `FOR UPDATE SKIP LOCKED` claiming to `process_due_schedules`
3. Enforce login throttling, or remove the dead setting
4. Merge `codex/account-lifecycle-tracking`

**Phase 2 — Hardening (1–2 weeks)**
5. Cadence-aware coverage (plan already written)
6. Externalise Postgres credentials; CA-issued certificate; documented backup/restore
7. Retention policy for events, report artifacts, raw results, audit logs
8. CI must set `COLLECTOR_MODE=mock` **and** `LIFECYCLE_BACKFILL_TEST_DATABASE_URL`, and fail on skips

**Phase 3 — Operational maturity**
9. Schedule the `Account Inventory` profile hourly
10. Route privileged-creation alerts beyond in-app (email/webhook/SIEM)
11. Load-test at production asset counts
12. Penetration test with the connector agent in scope

---

## 7. Honest summary

The engineering quality here is above average for an internal security tool —
particularly the test discipline, the fail-closed startup validation, and the
refusal to let fabricated mock data enter evidence tables. Those are the parts that
are hard to retrofit, and they are already done.

What is missing is the **last mile of productionisation**: a real secret store, a
scheduler safe to scale, throttling that is actually wired up, and a deployment
configuration that is not the development compose file.

The single most important point: **this application is a credential concentrator.**
It holds the keys to enumerate every account on every system you own. Shipping it
with a local file-based vault — one whose own code says not to — inverts its
security value. Fix B1 first, before anything else on this list.
