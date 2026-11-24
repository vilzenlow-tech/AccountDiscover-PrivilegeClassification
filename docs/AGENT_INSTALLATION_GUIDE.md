# Agent Installation Guide

Version: 2.0.0 — 2026-09-27

## Bundle

One agent installation can scan OS accounts and databases. Database modules are
optional; they connect from the agent host to the selected database endpoint.
Python 3.11+ and pip/venv are required. Windows and supported Linux hosts use the
same application wheels, with dependencies selected for the target OS by pip.
Solaris/AIX/HP-UX are SSH gateway targets; native local installs remain uncertified.

Build from the repository:

```bash
python scripts/agent/build_bundle.py --output outputs/adpct-agent-2.0.0.zip
```

Extract the ZIP on the target host. It contains the agent and discovery-core
wheels plus installers. It is not a fully offline dependency wheelhouse: pip
requires an approved package index for third-party drivers. No MSI/RPM/DEB or
Windows service wrapper is included.

Linux:

```bash
cd /opt/adpct-agent
ADPCT_MODULES=unix,databases,metrics sh install.sh
```

Windows PowerShell:

```powershell
cd C:\adpct-agent
$env:ADPCT_MODULES = "windows,databases,metrics"
.\install.ps1
```

Available modules: `windows`, `unix`, `oracle`, `mysql`, `mongodb`, `mssql`,
`postgresql`, `redis`, `databases` (all six), and `metrics`. The installer defaults
to Windows, Unix, all database drivers, and metrics. Restart after module changes
so heartbeat capabilities refresh. A missing/broken driver disables its scanner.

## Enrollment and operation

Generate an enrollment token in the console; approve the new agent as appropriate.
Run once as the intended service account, with a private writable home directory:

```bash
export ADPCT_HOME=/opt/adpct-agent
export CONSOLE_URL=https://console.example.internal
export REGISTRATION_TOKEN=<one-time-token>
.venv/bin/adpct-agent
```

On Windows use `.venv\Scripts\adpct-agent.exe` and set the same environment
variables, including `ADPCT_HOME=C:\adpct-agent` explicitly. After enrollment,
remove the registration token from the service environment.

The agent caches its identity and bearer token in `$ADPCT_HOME/config/agent.json`.
This file is permission-protected, **not encrypted**. Restrict Windows directory
ACLs to the service identity and administrators. Protect the whole home directory
on Linux. An optional `CONNECTOR_ID`/`CONNECTOR_TOKEN` environment override exists.

Results waiting for upload are encrypted under `$ADPCT_HOME/queue`; the adjacent
key must be protected by OS permissions. Upload retries preserve the same result,
checksum and chunk boundaries and do not rescan the database. Disk limits and
retention settings apply; logs report delivery failures.

Use a service supervisor for continuous operation. Example Linux unit:

```ini
[Unit]
Description=ADPCT Connector Agent
After=network-online.target
Wants=network-online.target

[Service]
User=adpct
Group=adpct
WorkingDirectory=/opt/adpct-agent
Environment=ADPCT_HOME=/opt/adpct-agent
Environment=CONSOLE_URL=https://console.example.internal
ExecStart=/opt/adpct-agent/.venv/bin/adpct-agent
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Create the dedicated account and grant only the permissions needed for discovery.
Enable the unit with `systemctl enable --now adpct-agent`. View logs with
`journalctl -u adpct-agent`. Windows requires a separately managed service runner.

## Connectivity and credentials

Use verified HTTPS to the console. Configure `console_ca_bundle` in agent.json
for a private CA, or `PROXY_URL` where needed. V2 credential retrieval rejects
unverified TLS and non-loopback HTTP; loopback HTTP is for local development only.

The agent needs network access to target ports: SSH 22, WinRM 5985/5986, Oracle
1521, MSSQL 1433, MySQL 3306, MongoDB 27017, PostgreSQL 5432, Redis 6379 (or configured
custom ports). Database modules still need suitable DB permissions. OS root does
not automatically confer database access. Agent SSH needs a pinned fingerprint.

## Run through the UI

1. Open Connectors, select the online enabled agent, and open Jobs / New Scan.
2. Select stored assets, scan type and execution mode. Unsupported combinations
   are disabled using the agent's reported capabilities.
3. Enable password-policy collection if required. Submit the job.
4. View the result and inspect per-target coverage, probes, warnings and counts.

V2 dispatch contains asset references only. The backend binds endpoint, platform,
instance, scope and stored credential reference. An assigned active job can obtain
only its bound credential. Never place passwords in a job payload.

Partial results retain discovered accounts and show missing evidence. A green
live-verification row requires a successful real-server result, not simply an
installed driver. See [Platform Coverage](PLATFORM_COVERAGE.md) for limitations.

## Upgrade and troubleshoot

Stop the agent, preserve config and queue/key, extract the new bundle, rerun the
installer and restart. Automatic upgrades are not implemented. Revoke the agent
in the console when decommissioning it.

- Pending enrollment: approve the agent in the console.
- Missing capability: install the relevant module and restart.
- Credential retrieval rejected: check verified HTTPS, assignment, job status,
  credential mapping and scope.
- Connection refused: check that the actual database listener is running and
  reachable from the agent host.
- Partial: inspect probe coverage and grant only the required read permissions.
- Local mode unavailable: target platform/host must match the native Linux agent.
- Upload queued: restore console connectivity and preserve the encrypted queue.
