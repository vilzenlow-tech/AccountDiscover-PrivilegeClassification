# OS and Database Agent Coverage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enable the missing OS and database scans through enrolled connector agents and verify each supported method through the frontend against actual servers.

**Architecture:** Keep the existing outbound agent enrollment, polling, heartbeat and result-upload flow. Extract reusable live collection and normalization into a portable Python package used by both backend collectors and agent adapters. Add explicit agent capabilities, scoped credential resolution, complete result ingestion and a capability-aware UI before certifying platforms.

**Tech Stack:** Existing Python/FastAPI/SQLAlchemy backend, Python connector agent, React/TypeScript frontend, pytest and existing database drivers. Shared code must not depend on the backend database, FastAPI, Celery, backend settings or mock mode. Package runtime and driver compatibility are release gates, particularly for legacy Unix.

**Spec:** This document's Scope and acceptance section captures the user's request to plan the missing OS and DB agent features. Source baseline: working tree and `outputs/platform-verification-test-results.xlsx`, inspected 2026-09-27. This is a plan only; no feature deployment or workbook status changes are authorized by completion of the plan itself.

## Global constraints

- Preserve the current uncommitted implementation and test changes; do not reset them or commit unrelated files.
- Keep newly created files and newly extracted modules below 500 lines. Split oversized existing touched modules along the boundaries below rather than adding large inline features.
- Read-only discovery: no password resets, database writes, new grants, or OS privilege changes as part of a scan.
- Use existing vault credentials through references. Never put passwords, keys, connection URIs containing secrets, password hashes or bearer tokens into job records, logs, exports or Excel.
- Enforce assigned agent, asset, platform, instance, port and execution mode at the server and agent boundaries. Reject unsupported combinations before execution.
- Distinguish implementation, unit tests, actual-server credential scans and actual-server enrolled-agent scans. One does not prove another.
- A missing driver, missing privilege, unavailable server or unsupported runtime must remain visible; never fabricate evidence or return mock data.
- Run targeted tests after code changes and frontend build checks for UI changes. Commit only reviewed task files; do not deploy or change access merely because a task says to commit.

## Scope and acceptance

The connector agent may run on a supported gateway and connect to a DB over its native protocol. A DB server does not need the agent installed on it. OS collection has two explicit modes: `local` means the agent inspects its own host; `ssh` or `winrm` means the agent inspects a remote host. Preserve these distinctions in job evidence and test IDs.

| Area / existing cases | Current evidence | Required deliverable |
|---|---|---|
| Oracle / DB-AG-004 | Backend/UI credential scan passes; no agent DB scanner | Agent-native DB connection to 192.168.101.125:1521, service freepdb1.FALSE; users, grants, roles and profiles |
| MySQL / DB-AG-001 | Backend/UI credential scan passes | Agent DB scan of 192.168.7.130:3306; user@host identity, grants, roles and supported policy metadata |
| MongoDB / DB-AG-002 | Backend/UI credential scan passes | Agent DB scan of 192.168.7.130:27017; auth database, users, roles and inherited privileges |
| MSSQL / DB-AG-003 | Backend/UI credential scan passes | Agent DB scan of 192.168.101.115:1433; server logins/roles and database-scoped roles |
| PostgreSQL / DB-AG-005 | Backend/UI credential scan passes | Agent DB scan of 192.168.7.130:5432/adpct_uam; roles, memberships and privilege metadata |
| Redis / DB-AG-006 | Direct/worker ACL scans pass; no agent result | Authenticated named-ACL agent scan against the actual lab Redis service; confirm a reachable address from the agent network |
| RHEL full / OS-AG-002 | Local basic agent scan passes; sudoers/shadow incomplete | Complete local account, group, privilege, aging and requested policy evidence on 192.168.7.130 |
| CentOS / OS-AG-003 | Basic Linux dispatcher exists; last host check unavailable | Complete local Linux path and actual enrolled-agent test on 192.168.7.132 |
| Ubuntu, SLES / OS-AG-006,007 | Basic Linux dispatcher exists; actual hosts absent | Same Linux completion with distro-specific probes and separate live hosts |
| Solaris, AIX, HP-UX / OS-AG-008,009,010 | Backend SSH collectors exist; no agent scanners or live targets identified | Agent-mediated SSH collectors plus separate local agent portability/certification for the existing local-agent cases |
| Windows / OS-AG-001,005 | Server agent evidence passes; Windows 11 host unavailable | Preserve working scanner; regression test server and verify Windows 11 at 192.168.7.131 when available |

**Green/Verified acceptance:** launch from the frontend, identify an enrolled agent and recent heartbeat, execute on the named actual target, upload and ingest a complete result, inspect required account/privilege/policy evidence, and record job ID, agent/version, target/instance, mode, timestamps, counts, limitations and retrievable evidence. Counts must reconcile with a contemporaneous direct-server query or trusted inventory; old counts are reference values, not hardcoded pass criteria.

**Status semantics:** `Verified` means the named case met its acceptance criteria; `Pending` means implemented and awaiting execution; `Blocked` means a prerequisite is missing; `Failed` means an actual execution did not meet its required checks. Platform coverage becomes complete only after every required method/version case passes. A successful gateway SSH scan cannot turn an existing local-agent case green.

## Review focus

1. A credential or result belonging to another agent, asset or DB instance must be rejected (Tasks 1–2).
2. Missing metadata permissions must retain useful observations and explicitly mark incomplete coverage; a full scan cannot silently pass (Tasks 2–5).
3. Driver failures, hangs, cancellation and console outages must produce bounded execution and retryable uploads without leaking credentials (Tasks 1, 3).
4. Repeated uploads and two DB instances on the same host must not duplicate or merge accounts, grants or policy evidence (Task 2).
5. Legacy runtime differences, missing commands, localization and nonlocal targets must not produce incorrect local OS evidence (Tasks 5–6).

## Delivery order and file boundaries

Deliver foundation and UI together with the Oracle pilot first. Migrate subsequent collectors individually so each backend path remains regression-tested. Complete Linux next, then certify legacy Unix as hosts become available. Do not hold Oracle delivery for unavailable legacy labs.

- `src/discovery-core/pyproject.toml` and `src/discovery-core/src/adpct_discovery/`: new installable package. `contracts.py` owns transport-neutral inputs/results, `enums.py` preserves wire values, `serialization.py` owns JSON conversion/redaction, `collectors/` owns platform logic, and `transports/` owns bounded connection/command runners.
- `backend/app/collectors/`: retain existing public collector interfaces and mock fixtures; migrate live implementations into the shared package one platform at a time. Preserve current MSSQL DB-role fixes.
- `connector-agent/adpct_agent/scanners/`: thin local/SSH/DB adapters and capability registry. `executor.py` remains job orchestration, not a growing catalog of collectors.
- `backend/app/services/connector_job_dispatch.py`, `connector_agent_capabilities.py`, `connector_job_credentials.py`: new focused services called by existing API routes. Split relevant routes from the oversized API module if needed.
- `backend/app/services/connector_result_ingestion.py` plus new `connector_result_validation.py` and `password_policy_ingestion.py`: validate provenance and persist complete normalized evidence.
- `frontend/src/pages/connectors/AgentScanForm.tsx` and `AgentJobResult.tsx`: new focused components used by `AgentDetail.tsx`; existing API types and endpoints supply capabilities/results.
- Build integration: `backend/pyproject.toml`, `backend/Dockerfile`, `docker-compose.yml`, `connector-agent/requirements.txt` and a new agent `pyproject.toml`. Ensure the shared wheel is available inside each Docker build context and the standalone agent distribution.

### Task 1: Versioned job contract, capabilities and scoped credentials

**Files:** create shared `contracts.py`, `serialization.py`; agent `scanners/registry.py`; backend services listed above; modify agent `main.py`, `client.py`, `config.py`, `executor.py`, backend API/schema/model files for connector agents, and add an Alembic migration if persisted capability/version fields are required.

**Interfaces:**
- `ScannerCapability(platform: str, modes: list[str], scan_types: list[str], available: bool, reason: str | None)`; report loaded driver availability and local OS compatibility in heartbeats, expose validated latest capabilities to the UI.
- Version-2 job payload: `schema_version`, existing `scan_profile`/`scan_mode`, `scan_type`, `collect_password_policy`, and `targets[{asset_id, platform, hostname, ip_address, port, instance, execution_mode, credential_id, options}]`. Server resolves authoritative asset connection details; restrict options to a typed per-platform allowlist.
- `TargetScanner.scan(target: TargetSpec, context: ScanContext) -> TargetResult`; context supplies a transient credential, deadline and cancellation signal. Credentials are never part of TargetResult.
- Authenticated `POST /connector-agents/{agent_id}/jobs/{job_id}/credentials/resolve` with `asset_id` returns only that assigned active job's credential over verified TLS with `Cache-Control: no-store`. Validate current agent enablement, job state, expiry, target binding and scope on every request. Polling, normal job reads and audit payloads contain references only.

- [ ] Add `test_connector_agent_capabilities.py` and `test_connector_job_credentials.py` under backend tests: unsupported platform/mode rejected before queuing; other-agent/other-asset, cancelled/expired/revoked jobs denied; no secret in job rows, normal API responses, logs or audit.
- [ ] Add agent `test_registry.py`, `test_credentials.py` and extend `test_executor_policy.py`: missing driver does not stop heartbeat, local/remote scope enforced, untrusted platform/options rejected, transient resolution occurs only after acceptance, deadlines/cancellation terminate collection.
- [ ] Run each new test module and confirm it fails for the missing interface before implementation.
- [ ] Implement capability-aware dispatch and reference-based credential resolution. Keep checksum verification on the persisted reference-only payload; resolve credentials separately after verification. Existing version-1 agents retain compatible supported jobs; never send them new DB jobs.
- [ ] Enforce target/environment/tag policy on the server and destination restrictions on the agent. Use bounded driver calls and a killable worker process for scans that cannot cooperate with cancellation.
- [ ] Re-run the new tests and existing agent Windows/policy tests; review and commit this foundation independently.

### Task 2: Complete and correctly attributed result ingestion

**Files:** shared `contracts.py`, `serialization.py`; backend `connector_result_validation.py`, `connector_result_ingestion.py`, `password_policy_ingestion.py`, `scan_service.py`, relevant policy/probe models and migrations; agent `executor.py` upload path.

**Interfaces:** `TargetResult` preserves existing target/account fields and adds `schema_version`, `execution_mode`, `instance`, `port`, `status` (`success|partial_success|failed`), `error_code`, `warnings`, `coverage`, `probes`, `password_policies`, `duration_ms`, timestamps and collector version. `coverage` maps each requested evidence section to `complete|partial|unavailable|not_applicable`. Store agent job provenance using the existing connector-agent job FK pattern, including policy evidence where a new nullable FK is needed; never substitute a connector job ID for a discovery-job FK.

- [ ] Add `backend/tests/test_connector_result_ingestion_db.py` and `test_connector_result_policy.py`: two Oracle services on one host stay separate; MySQL user@host and Mongo authDB/user identities survive; cross-job asset injection fails; duplicate upload is idempotent; lifecycle dates, scoped grants and policy exceptions survive normalization.
- [ ] Add tests for malformed/oversized evidence and missing required probes. A partial target preserves validated observed data but cannot clear prior evidence that was not successfully recollected or become full success. Test mixed success/partial/failed aggregate counts and UI-ready completeness reasons.
- [ ] Run new tests to observe failures; implement strict validation against the assigned job targets before any upsert. Require asset IDs for version-2 results, including instance/port consistency; preserve reviewed legacy behavior for version 1.
- [ ] Extract reusable policy persistence from `scan_service.py`; extend agent ingestion to persist lifecycle fields, probe metadata and policies, which the current path omits. Sanitize raw probe output at source; never upload shadow hashes or DB authentication strings.
- [ ] Gate final job completion on complete upload, checksum, processing success and required coverage. Make retry/re-upload safe without rerunning the remote scan.
- [ ] Run result tests plus existing asset-ingestion, connector-agent and password-policy tests; review and commit.

### Task 3: Oracle pilot and frontend end-to-end agent workflow

**Files:** shared `collectors/oracle.py`, `transports/oracle.py`; agent `scanners/database.py`, registry and packaging; backend `collectors/oracle_db.py`; new frontend components above, `AgentDetail.tsx`, `api/types.ts`, `api/apiSlice.ts`; driver/package build files listed above.

**Interfaces:** `collect_oracle(target: TargetSpec, context: ScanContext) -> TargetResult` using existing python-oracledb thin mode and Oracle service-name semantics. Backend wrapper maps to existing CollectionResult; agent adapter returns the shared result. The UI chooses enrolled agent, supported asset, execution mode, scan type and stored credential reference; no password entry is required for an already configured asset.

- [ ] Add `tests/discovery/test_oracle.py`, `connector-agent/tests/test_database_scanner.py` and backend contract-parity tests. Assert user/status/profile, role/system/object grants and policy metadata; test wrong service, unavailable listener, insufficient DBA view access, query timeout and safe driver error messages.
- [ ] Run those tests to confirm the missing feature, then extract existing live Oracle logic into the shared package. Preserve backend mock mode only in backend fixtures; agent execution always uses real collectors.
- [ ] Implement the capability-aware agent form and job result component. Replace the hardcoded local-RHEL asset filter; show target prerequisites and completeness reasons. Keep the normal central credential scan and enrolled-agent job identities visibly distinct.
- [ ] Add frontend tests using Vitest/Testing Library configured in `frontend/package.json` for the new form: compatible assets only, disabled capability explanation, no double submission, reference-only payload, partial result display and submitted job link. The current frontend has no test script; add one rather than assume `npm test` already works.
- [ ] Verify packaging in a clean agent environment with Oracle extras and no backend `app` package; missing Oracle extras must disable only Oracle. Build and test frontend.
- [ ] On an approved supported agent host with access to 192.168.101.125:1521, launch Oracle discovery from the UI. Confirm heartbeat, agent version, target result upload, ingestion and oracle instance in Accounts/Policy views. Compare required metadata to a direct read-only Oracle query at the same time.
- [ ] After the actual-server gate passes, update DB-AG-004 and its evidence in Excel to green. Prior UI credential scan counts (36) are comparison context only. Review and commit the pilot.

### Task 4: Remaining five database scanners

**Files:** new shared collector/transport modules for `mysql`, `mongodb`, `mssql`, `postgresql`, `redis`; corresponding backend wrappers; agent registry, DB adapter and optional driver dependency groups. Reuse existing `mssql_database_roles.py` behavior through the shared boundary.

**Interfaces:** each implements `collect_<platform>(target: TargetSpec, context: ScanContext) -> TargetResult` from Tasks 1–2. Use current driver families: PyMySQL, pymongo, pymssql, psycopg and redis-py. Choose tested compatible versions during implementation; do not require every DB driver for OS-only agent installs.

For each row, complete a separate failing-test → implementation → unit/parity tests → UI live test → review/commit cycle:

| Order / case | New test module under tests/discovery | Assertions and actual-server gate |
|---|---|---|
| MySQL / DB-AG-001 | test_mysql.py | user@host identity, direct/role grants, locked/expired status, metadata-version differences; .7.130:3306 |
| MongoDB / DB-AG-002 | test_mongodb.py | explicit auth DB, same user name in different DBs, role inheritance and unavailable policy metadata; .7.130:27017 |
| PostgreSQL / DB-AG-005 | test_postgresql.py | LOGIN vs group roles, superuser flags, memberships, database scope and valid-until; .7.130:5432/adpct_uam |
| MSSQL / DB-AG-003 | test_mssql.py | SQL/Windows principals, server and DB role scopes, inaccessible DB reporting, datetime serialization; .101.115:1433 |
| Redis / DB-AG-006 | test_redis.py | named-ACL auth, user flags/commands/key patterns, no password/hash disclosure; actual lab Redis reachable from the agent |

- [ ] For each driver test wrong credentials, missing read privileges, timeout and encrypted connection options; do not silently downgrade TLS or authentication.
- [ ] Test multi-target jobs: one failure must not discard successful targets or misreport aggregate status. Verify permission-limited results remain partial.
- [ ] Run each UI job through the enrolled agent and compare contemporaneous account identities/grants against direct-server evidence. Record reachable network address for Redis; `redis:6379` is valid only inside the network where that name resolves.
- [ ] Mark only the corresponding DB-AG case green after the live acceptance gate; keep earlier credentialed scan evidence intact.

### Task 5: Complete Linux local discovery and add agent-mediated SSH

**Files:** shared `collectors/linux.py`, `transports/local_unix.py`, `transports/ssh.py`, platform-neutral Unix parsing modules; backend `_linux_ssh.py`, `_unix_parsers.py`, `_ssh.py` wrappers; agent `scanners/unix.py`, registry, executor and packaging.

**Interfaces:** `collect_linux(target: TargetSpec, context: ScanContext) -> TargetResult`; transport selected explicitly by `execution_mode`. `local` validates actual OS/distro and host identity; `ssh` requires the assigned vault credential and persisted host-key validation. Probe commands come from a fixed catalog, not arbitrary user-provided shell text.

- [ ] Add `tests/discovery/test_linux.py` and agent `test_unix_scanner.py`: passwd/group, UID0, sudo grants, disabled/locked/expired state, aging, last login, PAM/login.defs policy; test RHEL/CentOS, Ubuntu and SLES command/config differences.
- [ ] Test nonlocal target rejection in local mode, distro mismatch, unreadable shadow/sudoers, missing lastlog, malformed NSS entries, permission-limited scans and SSH host-key mismatch. Only derive status/aging from shadow metadata; never return hashes.
- [ ] Run tests to show missing full collection, then move the current basic Linux logic out of executor and reuse shared parsing/probes for local and SSH execution. Collect privileged metadata only when preconfigured read access exists; a scan never changes sudoers or elevates itself.
- [ ] Preserve the already verified RHEL basic case OS-AG-004. Full discovery returns partial when required privilege/policy evidence is missing; update the existing test that currently accepts incomplete full discovery as success.
- [ ] Verify OS-AG-002 through the UI on .7.130, including direct OS comparison, then repeat independently on actual CentOS/Ubuntu/SLES hosts. Keep absent hosts blocked and record required runtime/access rather than guessing IPs.
- [ ] Add separate remote-SSH agent cases when that mode is exercised; do not use them as substitutes for local-agent evidence. Review and commit.

### Task 6: Solaris, AIX and HP-UX agent support and portability gates

**Files:** shared `collectors/solaris.py`, `collectors/aix.py`, `collectors/hpux.py`; existing backend wrappers; shared Unix transports; agent registry and optional dependencies; platform-specific installation scripts under `scripts/agent/` only after a supported live runtime is demonstrated.

**Interfaces:** reuse `TargetScanner`, Unix transport and TargetResult contracts. Start with remote SSH from a supported Linux/Windows gateway agent; local mode is advertised only on a tested native runtime with the required commands.

- [ ] Obtain actual hosts, OS versions, architecture, available maintained Python runtime, outbound console connectivity and read privileges. Validate agent enrollment/heartbeat/installability on each native host before promising local support. No Solaris/AIX/HP-UX lab hosts are currently recorded.
- [ ] Add parameterized `tests/discovery/test_legacy_unix.py`: Solaris user_attr/auth_attr/prof_attr and roles; AIX security users/groups/password-aging and RBAC; HP-UX account/group and trusted-system metadata. Include missing commands, locale variations, restricted files and incomplete optional metadata.
- [ ] Run failing tests, then extract platform-specific backend live logic using the common transport. Preserve native platform semantics; do not apply Linux UID thresholds or shadow format blindly.
- [ ] Verify remote agent SSH scans against each real platform and create separately identified remote-agent evidence cases. Test command timeouts and host-key validation.
- [ ] Make Windows/DB drivers optional so legacy local installs do not load them. Test process metrics, address discovery, TLS and service lifecycle on each native platform; do not assume systemd, `ip`, Linux /proc or Linux wheel availability.
- [ ] Run local UI-launched jobs on native enrolled agents for OS-AG-008/009/010. If a maintained runtime or required permissions are unavailable, retain Blocked with that exact reason; report remote gateway support separately. Review and commit each platform independently.

### Task 7: Live certification, regression and release evidence

**Files:** tests above, existing Windows scanner tests, `docs/PLATFORM_COVERAGE.md`, `connector-agent/AGENT_INSTALL.md`, `docs/AGENT_INSTALLATION_GUIDE.md`, `outputs/platform-verification-test-results.xlsx`, existing sanitized live-evidence JSON.

- [ ] Run Windows Server regression on .101.115 and retry Windows 11 OS-AG-005 on .7.131 when reachable. Windows does not require a new scanner solely because the desktop lab was unavailable.
- [ ] Exercise enrollment/approval, heartbeat, UI dispatch, polling, scoped credential resolution, execution, cancellation, upload retry after a console outage, ingestion and result display end-to-end. Verify an unsupported agent version yields an actionable prerequisite instead of a queued job destined to fail.
- [ ] Run `rtk proxy env PYTHONPATH=connector-agent python3 -m pytest connector-agent/tests -q`; run `rtk proxy python3 -m pytest tests/discovery -q` in a clean environment with the shared package installed.
- [ ] From backend, run `rtk proxy python3 -m pytest tests/test_connector_agents.py tests/test_connector_result_ingestion_asset.py tests/test_password_policy.py tests/test_unix_parsers.py tests/test_lab_database_accounts.py -q` plus the new task-specific tests. Use the configured lab integration marker only when actual targets/credentials are available; skipped tests do not establish verification.
- [ ] From frontend, run `rtk proxy npm test -- --run` after Task 3 adds the test script, then `rtk proxy npm run build`. Build backend images and standalone wheels; smoke-test clean installs, capability reporting and upgrade compatibility with an existing agent.
- [ ] For each actual-server UI execution, record case ID, job ID, enrolled agent ID/version, host, port/service, execution mode, start/end, account/probe/policy counts, status, limitations and evidence link. Capture job-specific counts rather than cumulative asset totals.
- [ ] Update the existing Excel cases and append evidence; green only for accepted cases. Add explicit gateway SSH rows instead of silently changing local case requirements. Recalculate totals and validate styles, job links and formulas.
- [ ] Correct stale support documentation: Linux is currently basic-local, UI is currently RHEL-only, and driver/runtime statements must reflect what was actually packaged and tested. Publish separate implementation and real-server verification tables by platform and execution mode.
- [ ] Release the Oracle pilot and subsequent platform batches independently. On regressions, disable the affected capability and roll back that agent package; retain historical evidence and working central credential scans.

## Dependencies and decisions before execution

- Use Oracle as the first complete vertical slice; its live endpoint is known and current central UI discovery passes.
- Use a supported Linux agent as the initial DB gateway; confirm it can reach Oracle, MSSQL and the three .7.130 DB services. Reuse approved vault references; never copy secrets into this plan.
- Existing lab availability is historical, not a current reachability promise. Recheck before each live gate. CentOS/Windows 11 last failed reachability; Ubuntu/SLES/Solaris/AIX/HP-UX need actual host details.
- Native legacy agent feasibility is an explicit prerequisite, not an assumed deliverable date. Gateway SSH provides useful earlier support while the strict local-agent cases remain open.
- DB connector support is larger than adding branches to executor: shared packaging, credentials, UI capability selection, data fidelity and agent-specific policy provenance are required for a correct end-to-end result.
- This plan does not estimate calendar completion until the missing lab hosts and native runtime choices are known. Foundation + Oracle is the first independently reviewable release.
