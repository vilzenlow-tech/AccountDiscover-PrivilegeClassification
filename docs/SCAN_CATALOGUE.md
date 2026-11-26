# Scan Catalogue — What Each Scan Is For, and When to Use It

**Version date:** 2026-08-14
**Audience:** IAM operators, security analysts, auditors
**Companion documents:** `SCAN_TYPES_GUIDE.md` (scan-type detail), `PLATFORM_COVERAGE.md`, `RBAC_GUIDE.md`

> **Branch note:** the `Account Inventory` profile and everything under
> "Lifecycle detection" live on branch `codex/account-lifecycle-tracking` and are
> **not yet merged**. Every other scan described here is on the main line.

---

## 1. The four axes — why "which scan?" is confusing

A scan is not one choice. It is **four independent choices** that compose, which is
the usual source of confusion:

| Axis | Question it answers | Where it is set |
|---|---|---|
| **Scan type** | *What is my intent?* Drives credential validation and whether password policy is collected. | Per launch (`scan_type`) |
| **Scan profile** | *Which platforms, and which probes?* | Reusable, named (`ScanProfile`) |
| **Credential mode** | *Whose credentials?* | Per launch (`credential_mode`) |
| **Probe selection** | *How much work per host?* | On the profile (`probe_selection`) |

A launch = **type × profile × credential mode**. The profile carries the probe
selection.

> **Correction to `SCAN_TYPES_GUIDE.md` (dated 2026-06-28):** that guide states the
> scan type "does not yet narrow individual probes". That remains true of *scan
> types* — but probe narrowing now exists on the **profile** axis via
> `probe_selection`, and collectors honour it. Narrow-scan support is what makes
> the `Account Inventory` profile cheap enough to run hourly.

---

## 2. Scan types — intent

Six values. The type governs credential validation and password-policy collection;
it does **not** select platforms.

| Scan type | Purpose | Use when | Credential |
|---|---|---|---|
| `basic_discovery` | Lightweight, no credential supplied | Connectivity checks, mock/dev, low-impact experiments | Not required |
| `credentialed_discovery` | Standard authenticated account inventory | The everyday scan — accounts + entitlements | **Required** |
| `privileged_accounts` | Focus on privileged identity discovery | Privileged-access reviews, PAM onboarding | **Required** |
| `password_policy` | Force password-policy collection | Policy compliance review; forces `collect_password_policy=true` | **Required** |
| `interactive_classification` | Windows interactive-logon capability evidence | Determining who can log in interactively (rights + 4624 history) | **Required** |
| `full_discovery` | Everything the collector supports | Baseline onboarding, quarterly audit evidence | **Required** |

**Practical note:** all five credentialed types run the same platform collector.
Choose by *intent and audit trail* — the type is recorded on the job and is what an
auditor sees. `password_policy` is the only type that changes collection behaviour
(it forces policy collection on).

---

## 3. Scan profiles — scope and cost

19 seeded profiles. All default to `mode: safe`.

### 3.1 Catch-all

| Profile | Platforms | Purpose | Use when |
|---|---|---|---|
| **Full Scan** | *all* | Unrestricted sweep of every enabled asset | Baseline onboarding; the profile used by the one-click daily discovery schedule |
| **Account Inventory** ⭐ | *all* | **Account enumeration only** — no entitlement expansion, no sudoers parsing, no password policy | **Fast new-account / new-PID detection.** Cheap enough to run hourly |

⭐ *Branch-only.* This is the profile that shortens privileged-account detection
latency from a full-scan interval to roughly an hour. It narrows probes to each
platform's account-enumeration set and is still authoritative for account
disappearance, so it does not sacrifice correctness for speed.

### 3.2 Operating-system groups

| Profile | Platforms | Use when |
|---|---|---|
| **OS Scan** | rhel, centos, ubuntu, sles, solaris, aix, hpux, windows | All servers, no databases |
| **Unix / Linux Scan** | rhel, centos, ubuntu, sles, solaris, aix, hpux | All SSH-based hosts |
| **Linux Scan** | rhel, centos, ubuntu, sles | Modern Linux only — excludes legacy Unix |
| **RHEL / CentOS Scan** | rhel, centos | Red Hat estate |
| **Ubuntu Scan** | ubuntu | Ubuntu estate |
| **SLES Scan** | sles | SUSE estate |
| **Legacy Unix Scan** | solaris, aix, hpux | Legacy platforms, often with different maintenance windows |
| **Windows Scan** | windows | Windows Server estate — **where privileged IDs concentrate** |

### 3.3 Database groups

| Profile | Platforms | Use when |
|---|---|---|
| **Database Scan** | mysql, mssql, mongodb, oracle_db, postgresql, redis | All databases |
| **Relational DB Scan** | mysql, mssql, oracle_db, postgresql | Relational only |
| **NoSQL / Cache Scan** | mongodb, redis | NoSQL and in-memory stores |

### 3.4 Individual databases

**MySQL / MariaDB**, **MSSQL**, **MongoDB**, **Oracle DB**, **PostgreSQL**, **Redis** —
one profile each. Use when a single platform has its own change window, credential
owner, or DBA team.

---

## 4. Credential modes

| Mode | Behaviour | Use when |
|---|---|---|
| `none` | No credential resolved | `basic_discovery` only; most collectors return nothing useful |
| `asset` | Credential attached to each asset | **Default.** Per-host or per-instance service accounts |
| `connector` | Credential from the connector definition | One shared scanning identity across a platform group |

---

## 5. Choosing a scan — decision table

| I want to… | Type | Profile | Credential | Cadence |
|---|---|---|---|---|
| Onboard a new estate and get a baseline | `full_discovery` | Full Scan | asset | Once, then daily |
| Detect new privileged accounts quickly | `credentialed_discovery` | **Account Inventory** | asset | **Hourly** |
| Keep inventory current across everything | `credentialed_discovery` | Full Scan | asset | Daily |
| Prepare a privileged-access review | `privileged_accounts` | Full Scan / Windows Scan | asset | Quarterly |
| Check password-policy compliance | `password_policy` | Relevant platform group | asset | Quarterly |
| Determine who can log in interactively (Windows) | `interactive_classification` | Windows Scan | asset | Semi-annual |
| Investigate one platform after an incident | `credentialed_discovery` | That platform's profile | asset | Ad hoc |
| Verify connectivity before credentials exist | `basic_discovery` | Any | none | Ad hoc |

---

## 6. Recommended operating pattern

A workable steady state for most estates uses **three schedules**, not one:

| Schedule | Profile | Cron (GMT+8) | Purpose |
|---|---|---|---|
| Hourly account inventory ⭐ | Account Inventory | `0 * * * *` | Fast new-PID detection |
| Daily full discovery | Full Scan | `0 2 * * *` | Entitlements, policy, full evidence |
| Quarterly deep review | Full Scan (`privileged_accounts`) | `0 3 1 */3 *` | Certification evidence |

**Why hourly plus daily rather than hourly alone:** the narrow profile deliberately
skips entitlement expansion and password policy. It answers *"has an account
appeared?"* quickly; the daily full scan answers *"what can it do?"*.

### A caution that matters more than profile choice

**Detection is only as fresh as your last successful scan.** A scan profile
restricted to Linux does not cover Windows, and a schedule that fires annually
provides effectively no detection. Check the coverage indicator on the lifecycle
page rather than assuming an enabled schedule means an asset is watched — and see
the production-readiness report for a known defect where infrequent schedules are
reported as adequate.

---

## 7. What no scan does

- **No network discovery.** Assets must be onboarded first; this is not a subnet scanner.
- **No real-time detection.** All detection is scan-delta, so latency equals the scan interval, and an account created *and* deleted between two scans is never seen.
- **No actor attribution.** Scans cannot say *who* created an account — only that it appeared.
- **No password policy on PostgreSQL, MySQL, or MongoDB.** Those engines expose no native policy; MongoDB reports authentication mechanisms only.
