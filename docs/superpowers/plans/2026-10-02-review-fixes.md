# Fix six account-discovery review findings

## Authorization and roles

The user requested `claudex-loop solve these` for the six findings in this chat.
Codex is host, planner and builder. Claude independently reviews the plan and
inspects the final code in a fresh session. No model/effort overrides requested.
Limits: five completed plan reviews, two fix rounds, two fresh inspections.
Implementation is authorized; commit, push and deployment are not requested.

## Goal and acceptance criteria

1. Passkeys register with a database created by Alembic, and existing databases
   gain the missing timestamp default through a new migration.
2. Incomplete central portable collection cannot erase existing grants or
   downgrade account classification; a complete scan still updates normally.
3. Complete agent password-policy results containing a lockout threshold ingest
   successfully, retain enum identity fields, and produce applicable findings.
4. Production credential resolution works behind the Compose nginx TLS proxy;
   direct HTTP and spoofed forwarding headers from untrusted peers remain denied.
5. Windows v2 results, including already-spooled payloads, normalize PowerShell
   5.1 dates into valid UTC ISO timestamps before canonical ingestion;
   null/invalid dates remain unknown and cannot invalidate an entire upload.
6. Oracle unlimited password lifetime and failed-login limits normalize to zero
   (disabled), including DEFAULT inheritance, and trigger the existing rules.

## Evidence and assumptions ledger

- `backend/alembic/versions/0014_passkey_authentication.py` lacks a created_at
  default; `app/models/authentication.py` expects a server-generated timestamp.
  Revision 0016 exists locally; new repair revision will be 0017 after 0016.
- `backend/app/collectors/_portable.py` bypasses runtime completeness checks.
  `scan_service.run_target` then replaces grants and classifies unconditionally.
  Shared `runtime.REQUIRED`, warnings and failed probes provide completeness data.
- `password_policy_ingestion.ingest_agent_policies` overwrites enum objects with
  wire strings; `password_policy_rules._check_lockout` dereferences `.value`.
- `docker-compose.yml` keeps backend internal. nginx forwards HTTPS as HTTP and
  sets X-Forwarded-Proto, but Uvicorn trusts only loopback by default.
- `connector-agent/adpct_agent/scanners/windows.py` returns raw LastLogon values;
  v2 validation requires datetime-compatible account fields.
- `src/discovery-core/src/adpct_discovery/collectors/oracle_policy.py` treats
  UNLIMITED as unknown; the shared policy contract reserves zero for disabled.
- Current checkout contains extensive user changes. Pre-build HEAD is
  `d2d813eb30f279df1126846b6a8c15b3bc2c52a7`. Preserve them and snapshot touched files
  outside the checkout before edits so the task's incremental diff is reviewable.

## Implementation decisions

- Add `server_default=sa.func.now()` in migration 0014 for fresh schemas and a
  small 0017 repair migration for existing installations. Test actual migration
  DDL and ORM insert, not metadata.create_all alone. PostgreSQL uses ALTER COLUMN.
  SQLite tests use batch_alter_table only with foreign_keys disabled; explicitly
  reject an enabled-FK SQLite connection before rebuilding instead of risking
  ON DELETE SET NULL on authentication activity references. Test reference
  preservation and the enabled-FK refusal, plus downgrade/default removal.
- Carry an entitlements_complete flag (default true for unchanged collectors) on
  backend CollectionResult. The portable adapter conservatively marks it false
  for missing/failed required probes, supplemental failures or warnings. Central
  run_target still persists evidence and observed accounts, but incomplete scans
  preserve existing grants and merge newly observed grants without deleting old
  ones. Unknown/default values must not erase prior known fields on partial
  updates. Evaluate observed evidence with upgrade-only classification: new
  privileged accounts are classified/notified; existing privilege severity, risk
  and confidence cannot be lowered. Retain all previous findings. Do not infer
  removal/downgrade from missing findings in an incomplete target when computing
  job deltas. Existing password-never-expiry rules may emit positive findings,
  but partial observations must never delete prior evidence/findings.
  Mark the target partial_success; include that status in the worker's terminal
  gate so finalize_job executes. finalize_job must aggregate partial targets into
  partial_success and totals {total, success, partial, failed}; these buckets are
  disjoint. Preserve current retry-failed scope (partial results are terminal and
  can be rescanned through a new job, not silently retried).
  Update scanProgress and list/detail totals to count/display partial targets;
  add a frontend regression showing a completed mixed job is 100% complete.
  Test actual worker finalization, new privileged-account notification on partial
  evidence, preserved high severity for existing accounts, and complete controls.
- Forward authoritative job scan_type into target options. Use the reduced Linux
  basic-discovery probe set; basic discovery never authorizes replacing full
  grants/classification. Mock and existing nonportable collectors retain their
  current default complete behavior. A complete scan must still replace grants.
- Ingest password policies from typed NormalizedPasswordPolicy values using the
  existing Pydantic adapter, retaining original key presence for partial-update
  semantics. Exclude policy_source/policy_scope/policy_name from generic assignment
  and explicitly assign validated identity enums. Return 422 for invalid values;
  tests cover numeric strings/floats, bool coercion, and complete/partial updates.
  Central policy persistence on partial/collection-error results also skips None
  field overwrites and skips finding replacement, preserving prior policy data.
- Keep HTTPS enforcement. Give nginx a fixed IPv4 address on a dedicated internal
  Compose TLS-proxy network, connect backend there under an unambiguous alias,
  route nginx's API upstream through that alias, and trust only that nginx address
  in Uvicorn. Keep default networks for existing database/frontend connections.
  Document configurable subnet/address defaults in .env.example, and ensure the
  same address feeds Compose assignment and Uvicorn's allowlist. Never trust '*'.
  Set the API X-Forwarded-For header to $remote_addr so client-supplied chains are
  discarded. Test real client-IP propagation and ignoring forged headers from
  untrusted peers. Correct client IPs will change rate-limit/environment hashes;
  existing users may see one new-environment event after deployment.
- Normalize Windows datetime fields at the server's v2 result-validation boundary
  before the existing strict datetime validation. A small helper may live beside
  connector_result_validation. Accept ISO and `/Date(milliseconds[+/-HHMM])/`,
  interpreting epoch milliseconds as UTC; retain null and handle invalid/out-of-
  range values as unknown with a generic warning and partial status. This repairs
  already-spooled payloads without rewriting their bytes/checksums: rewriting at
  upload could conflict with previously persisted chunks. Keep unrelated datetime
  validation strict. Test canonical output, malformed dates and chunked retries.
- Map UNLIMITED to zero only for PASSWORD_LIFE_TIME and FAILED_LOGIN_ATTEMPTS.
  Share DEFAULT resolution with the oracle_db account path so inherited unlimited
  lifetimes also set password_never_expires consistently, even without policy
  collection. Compare sentinels case-insensitively after stripping whitespace.
  Keep unrelated Oracle sentinels/unknowns untouched and preserve raw evidence.
- Add targeted regression tests before production fixes. Keep new/edited small
  files below 500 lines; avoid unrelated refactors or new dependencies.

## Verification contract

From the repository root, with the existing backend virtualenv:

```sh
rtk proxy env APP_ENV=test PYTHONPATH=backend:src/discovery-core/src:connector-agent backend/.venv/bin/python -m pytest backend/tests/test_passkey_auth.py backend/tests/test_connector_v2.py backend/tests/test_connector_result_ingestion_asset.py backend/tests/test_connector_agents.py backend/tests/test_password_policy.py backend/tests/test_review_regressions.py -q
rtk proxy env APP_ENV=test PYTHONPATH=backend:src/discovery-core/src:connector-agent backend/.venv/bin/python -m pytest tests/discovery -q
rtk proxy env APP_ENV=test PYTHONPATH=backend:src/discovery-core/src:connector-agent backend/.venv/bin/python -m pytest connector-agent/tests -q
rtk proxy npm --prefix frontend run build
rtk proxy npm --prefix frontend test -- --run
rtk proxy git diff --check
```

Expected: all tests pass, frontend build succeeds, no diff whitespace errors.
Create backend/tests/test_review_regressions.py for agent policy typing, proxy
trust, and Windows v2/spooled-result validation. Migration tests extend existing
backend/tests/test_passkey_auth.py; central/Oracle tests extend discovery tests
(or a new focused file under tests/discovery if needed to keep files below 500).
Regression coverage includes real migration-created insert/default repair,
central snapshot preservation on metadata failure and complete-collection control,
agent policy upload with lockout data, trusted/untrusted proxy ASGI requests wired
to parsed Compose configuration, Windows output accepted by the v2 validator,
Oracle disabled-limit findings plus finite/unknown controls. Compose validation
uses `docker compose config --no-env-resolution` without launching services.
Run tests that create relative SQLite files from a temporary working directory
if needed, passing absolute test/PYTHONPATH paths; record exact commands used.
No live Windows/Oracle/PostgreSQL targets or TLS deployment are assumed available;
report those integration limits. Fix only failures attributable to this task.

## Review boundaries

Reviewers use the installed claudex runner with Claude's safe, read-only tools;
no host tool/credential inheritance is assumed. Existing tests are local.
Plan/log are the only requested documentation artifacts beyond .env inline notes.
No dependency upgrade, full redesign, unrelated edits, commit, or deployment.

## Independent review dispositions (round 1)

- F1/F2 accepted: partial central updates replace the overbroad failure gate; scan
  type, classification/grant preservation and partial aggregation are explicit.
- F3 accepted: typed policy values, including numerics/booleans, reach rules.
- F4 accepted with safer remedy: normalize server-side after checksum validation
  so old spool chunks remain byte-identical and do not conflict on retry.
- F5 accepted: one DEFAULT helper serves policy and account paths.
- F6 accepted: guard SQLite FK-enabled batch rebuild; prove existing references
  survive supported migration and unsupported unsafe mode is rejected.
- F7 accepted: trusted client-IP tests and overwrite client-supplied XFF at nginx.
- F8 accepted: explicitly name the new regression file and its responsibilities.
- Final inspection uses a per-invocation Git exclude for .worktrees/ only: that
  unrelated nested checkout is not a changed application submodule. All relevant
  source remains in the manifest; repository ignore configuration stays intact.

## Independent review dispositions (round 2)

- R2-1 accepted: worker terminal gate includes partial_success and receives an
  execution-level regression. Retry-failed continues to mean failed targets.
- R2-2 accepted: disjoint partial total plus frontend progress/list/detail display
  and a mixed completed-job test.
- R2-3 accepted: preserve grants by union and classify observed evidence upgrade-
  only, retaining notification of new privileged users and preventing downgrades.
- R2-4 accepted: partial central policy updates retain prior known fields/findings.
- R2-5 deferred as pre-existing v1 behavior outside the six findings. The new
  Windows helper handles the v2 validation boundary, including old v2 spool files;
  no claim is made about repairing the legacy v1 date parser.
