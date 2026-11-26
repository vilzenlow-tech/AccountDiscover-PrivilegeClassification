# Admin Guide

This guide is for administrators who operate the tool, manage users, maintain inventory, configure discovery, and review audit-sensitive workflows.

## Admin Responsibilities

Administrators normally manage:

- Users, roles, activation, lockout recovery, and password resets.
- Assets, asset groups, tags, connectors, and credentials.
- Scan profiles, scan schedules, and scan execution.
- Connector-agent enrollment and approval.
- Rule seeding and custom rules.
- Export access and audit log review.

## First Run

The seeded demo administrator is available only when demo seeding is enabled in development or test mode. Production-like environments should use explicit seeding and strong secrets.

If a first-run account has `must_change_password=true`, sign in and complete the password change before using the rest of the application.

## User Management

User management endpoints are under `/api/v1/users`, `/api/v1/roles`, and `/api/v1/permissions`.

Common tasks:

- Create a user.
- Assign one of the seeded roles.
- Activate or deactivate a user.
- Reset a password.
- Change a user's role.
- Confirm available permissions.

Security notes:

- Password reset creates a temporary password state and should force a change.
- Ten consecutive wrong passwords lock the account for 15 minutes. Failed sign-ins and wrong current passwords at `POST /api/v1/auth/change-password` count toward the same ten. The user stays active. While the lock holds, every sign-in answers `401 Invalid credentials`, even with the correct password, and each attempt is audit logged as `auth.login.locked`. A password change answers `403 Account temporarily locked. Try again later.`, whatever password is sent, and is audit logged as `auth.password_change_locked`. Attempts during the lock are not counted and do not extend it. The lock ends by itself after 15 minutes. Re-enabling the user (`PATCH /api/v1/users/{id}/status` with `is_active: true`) clears it at once.
- Sign-in is also limited per client IP address, set by `APP_RATE_LIMIT_LOGIN_PER_MIN` (default `5` attempts per minute). Password sign-in and passkey sign-in each get their own budget of that size, so using up one never blocks the other. Password changes spend the password budget. Every attempt counts, successful ones included, and it is counted before the credentials are checked. Over the limit, the response is `429` with `Retry-After: 60`.
- The budget is per IP address, not per user. Users behind one NAT or egress proxy share one budget, so a busy shared IP can be throttled. If that happens, raise `APP_RATE_LIMIT_LOGIN_PER_MIN`.
- How the client IP address is found: uvicorn runs with `--proxy-headers --forwarded-allow-ips` set to the nginx address (`ADPCT_PROXY_IP`, default `172.30.250.2`), so it takes the client address from the `X-Forwarded-For` header, and trusts that header only on connections from nginx. nginx overwrites the header with `$remote_addr`, the address that connected to nginx, so a client cannot choose its own address by sending `X-Forwarded-For`.
- If a load balancer or another reverse proxy sits in front of nginx, `$remote_addr` is that proxy's address, and every user then shares one budget. Configure nginx's real IP module to trust that proxy (`set_real_ip_from <proxy address>;` and `real_ip_header X-Forwarded-For;`), so `$remote_addr` is the real client again. Name only that proxy in `set_real_ip_from`: any other trusted address could set its own client address.
- Admin actions are audit logged.
- There is no SSO or external identity provider integration in the current code.

## Role Selection

Use the smallest practical role:

- `admin`: full administrative operation.
- `security_analyst`: security investigation and scan operation.
- `operator`: operational scan execution and inventory support.
- `auditor`: read-heavy access and review/export workflows.
- `viewer`: read-only dashboard and inventory viewing.

See `docs/RBAC_GUIDE.md` for the effective matrix and current limitations.

## Inventory Administration

Assets are the scan targets. A scan cannot directly expand arbitrary CIDR ranges today; import or create assets first, then select by asset, tag, connector, environment, platform, or all enabled assets.

Recommended asset fields:

- Hostname or address.
- Platform.
- Environment.
- Owner.
- Connector.
- Tags that describe scope, location, criticality, or Windows server/desktop role.

CSV import and template download are available through the assets API and UI.

## Tags And Groups

Use tags for dynamic operational targeting:

- Environment slices such as `prod`, `uat`, or `lab`.
- Ownership slices such as application or support team.
- Windows role hints such as `windows_role=server`.
- Compliance scopes.

Tags can be assigned to individual assets or in bulk. Tags cannot be deleted while still assigned.

Asset groups are another grouping mechanism for scan scope. Use them when a stable named set is easier than tag filters.

## Connectors

Connectors describe how the backend reaches targets. Connector kind must match the target platform family.

Recommended flow:

1. Create connector.
2. Assign credential.
3. Attach connector to assets.
4. Use connector test before running scans.
5. Launch a small scan before broad production scope.

Connector test checks kind/platform compatibility, credential/vault availability, and basic reachability. In mock mode, connector test returns synthetic success.

## Credentials And Vaults

Credential metadata is stored in the database. Secret material is not returned by the API.

Current vault behavior:

- Local vault is implemented with Fernet encryption.
- Persistent local vault encryption should use the Docker secret at `/run/secrets/vault_fernet_key`, an env key file, or `VAULT_LOCAL_FERNET_KEY`.
- If no persistent key is configured, an ephemeral key may be generated and stored secrets will not survive restarts.
- External vault providers are placeholders and raise `NotImplementedError`.

Administrative controls:

- Keep credentials least-privileged.
- Rotate credentials outside the tool, then update stored secret material.
- Disable or delete stale credentials.
- Confirm scan service accounts have only the permissions needed for their platforms.

### Cutover: local vault to HashiCorp Vault

Production-like environments (`uat`, `staging`, `production`) refuse `local` credentials. An install that still holds scan credentials in the local encrypted store moves them once with `app.cli.migrate_local_secrets_to_hashicorp`. Run it on the backend host or container, with the application's normal environment (`APP_ENV`, `DATABASE_URL`, `VAULT_ADDR`, and the local vault key so the old secrets can be decrypted).

1. **AppRole policy (read only).** Create a policy that grants only `read` on the KV v2 data path, and bind an AppRole to it. The application never writes to Vault.

   ```hcl
   path "secret/data/adpct/credentials/*" {
     capabilities = ["read"]
   }
   ```

   Use your own `{mount}` and `{prefix}` in place of `secret` and `adpct/credentials`.

2. **Docker secrets for the AppRole.** Put the role id and secret id in files and point the app at them. Never use inline env values.

   - `VAULT_PROVIDER=hashicorp`
   - `VAULT_ADDR=https://...` (https is required in production-like environments; set `VAULT_CACERT` for a private CA)
   - `VAULT_NAMESPACE=<namespace>` on HCP Vault or Vault Enterprise, where the AppRole, the policy and the KV mount live in a namespace. Leave it unset on open-source Vault. The application and the cutover script send it on every request.
   - `VAULT_APPROLE_ROLE_ID_FILE=/run/secrets/vault_role_id`
   - `VAULT_APPROLE_SECRET_ID_FILE=/run/secrets/vault_secret_id`

   Give the Celery worker the same settings and secret files as the API. The worker reads the SMTP password from Vault, and it runs the same startup checks: in a production-like environment it refuses to start with `VAULT_PROVIDER=local` or an incomplete HashiCorp configuration.

3. **Migration token (one time).** Issue a short-lived token that can `create` and `update` on `{mount}/data/{prefix}/*`, separate from the AppRole (in the same namespace, if you use one). Put it in a file and set `VAULT_MIGRATION_TOKEN_FILE` to that path for this run only. Only this script writes to Vault.

4. **Dry run.** This is the default. It lists each local credential with the `vault_ref` it will get and whether its local secret can be read. It writes nothing and prints no secrets.

   ```bash
   python -m app.cli.migrate_local_secrets_to_hashicorp --mount secret --prefix adpct/credentials
   ```

5. **Apply.**

   ```bash
   VAULT_MIGRATION_TOKEN_FILE=/run/secrets/vault_migration_token \
     python -m app.cli.migrate_local_secrets_to_hashicorp --apply --mount secret --prefix adpct/credentials
   ```

   For each credential the script reads the local secret, writes it to `{mount}/data/{prefix}/{credential_id}`, re-reads it through the application's AppRole (proving the read-only policy works), and only then switches the row to `hashicorp` with `vault://{mount}/{prefix}/{credential_id}#password` and writes a `credential.migrated_to_vault` audit entry. It stops at the first failure and leaves that row on `local`. Fix the cause and run it again: rows already migrated are skipped.

6. **Test scan.** Run a scan with a migrated credential and confirm it authenticates.

7. **SMTP password.** Skip this step if report email does not sign in to the mail server (`SMTP_USERNAME` is unset). The script moves only credential rows. The SMTP password is a setting, `SMTP_PASSWORD_VAULT_REF`, and still names an entry in the local store, which the next step deletes. Move it first:

   1. Get the mail account's password from its owner, or rotate it now. The tool cannot print it from the local store.
   2. Write it under the same prefix the AppRole policy grants, here `secret/data/adpct/credentials/smtp`, with the migration token from step 3:

      ```bash
      VAULT_TOKEN="$(cat /run/secrets/vault_migration_token)" \
        vault kv put -mount=secret adpct/credentials/smtp password=-
      ```

      `password=-` makes Vault read the value from standard input, which keeps it out of shell history and the process list: paste or pipe it in, then press Ctrl-D. Add `-namespace=<namespace>` if you use one. Any path under `{mount}/data/{prefix}/` works.
   3. Set `SMTP_PASSWORD_VAULT_REF=vault://secret/adpct/credentials/smtp#password` for both the API and the worker, keep `SMTP_USERNAME`, and restart both. With `VAULT_PROVIDER=hashicorp`, startup refuses any `SMTP_PASSWORD_VAULT_REF` that is not a `vault://` ref, so an old local-store key shows up at restart, not at the first report email.
   4. Run a report with an email recipient and confirm the email arrives. A run that shows `SMTP credential retrieval failed` means the worker cannot read the new path: check the ref and the policy before going on.

8. **Clean up.** Only after steps 6 and 7 pass: delete the local store file `/app/vault_data/local_vault.json` (in the containers; `backend/vault_data/local_vault.json` in the checkout mounted at `/app`) and the local Fernet key (`secrets/vault_fernet_key`, mounted at `/run/secrets/vault_fernet_key`, or whatever `VAULT_LOCAL_FERNET_KEY_FILE` or `VAULT_LOCAL_FERNET_KEY` names). The script never deletes either. Then revoke the migration token and delete its file.

## Scan Profiles

Scan profiles define repeatable discovery behavior:

- Scan type.
- Platforms.
- Target scope.
- Timeout and retry settings.
- Policy collection flags.
- Optional concurrency and throttle fields.

Important limitation: concurrency and throttle fields exist in profile/config data, but target fan-out is primarily controlled by Celery dispatch. Do not rely on these fields alone for hard production rate limiting.

## Scan Launch

Available scan types:

- Basic Discovery.
- Credentialed Discovery.
- Privileged Accounts.
- Password Policy.
- Interactive Classification.
- Full Discovery.

Credentialed scan types require a valid credential unless the scan uses credential mode `none` or mock mode is active. Password policy scan type forces password policy collection.

Common launch scopes:

- All enabled assets.
- Platform.
- Selected assets.
- Tag.
- Environment.
- Connector.
- Bulk hostname/IP match against existing assets.

## Scan Scheduling

Schedules use cron expressions and GMT+8 semantics in the scheduler service.

Operational notes:

- Scheduler checks due schedules roughly every 30 seconds.
- Schedules marked `requires_approval` are skipped and advanced; no approval queue is implemented.
- Confirm worker and beat services are running.

## Connector Agent Administration

Connector-agent administration includes:

- Generate enrollment token.
- Approve pending agent when required.
- Enable, disable, revoke, or rotate token.
- Update settings.
- Dispatch agent jobs.
- Review heartbeats, logs, and result uploads.

Current implementation uses bearer token authentication. mTLS/certificate enrollment fields are not implemented as a security boundary.

The standalone connector agent has real Windows WinRM scanning logic. Non-Windows job execution in the standalone agent is currently placeholder behavior.

## Finding Review

Findings are produced by the scan service and rules engine. Review states are append-only records:

- `unreviewed`
- `acknowledged`
- `risk_accepted`
- `remediated`
- `false_positive`

Use comments to record the reason for a state change. Use follow-up scans to verify remediation.

## Password Policy Administration

Password policy data can be collected from supported platforms and manually upserted through the API.

Admin tasks:

- Review policy summary.
- Review policy findings.
- Create account exceptions.
- Compare policies.
- Export CSV or Excel reports.

See `docs/PASSWORD_POLICY_GUIDE.md` for limitations and field definitions.

## Exports

Implemented export areas:

- Account CSV.
- Account Excel.
- Housekeeping CSV.
- Password policy CSV.
- Password policy Excel.

Account exports support `only_privileged=true` and cap output at 50,000 rows. Export operations are audit logged.

## Audit Review

Audit logs can be reviewed through `/api/v1/audit`.

Implemented audit coverage includes authentication, permission failures, user actions, inventory changes, scans, findings, password policy actions, exports, and connector-agent operations.

Limitations:

- No configured retention policy.
- No WORM storage.
- No cryptographic signing.
- No built-in SIEM forwarding.

## Production Readiness Checklist

Before production:

- Set `APP_ENV=production`.
- Use a strong `APP_SECRET_KEY`.
- Disable demo mode and demo seeding.
- Use `COLLECTOR_MODE=live`.
- Configure TLS certificates under nginx.
- Configure persistent local vault encryption or implement an external vault provider.
- Confirm CORS origins.
- Confirm backup and restore for PostgreSQL and vault data.
- Define data retention for audit logs, raw evidence, scan results, connector logs, and exports.
- Review route RBAC and frontend RBAC drift.
- Correct the stale Makefile backend `npm` commands.
