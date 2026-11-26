"""Password-policy persistence shared by central and enrolled-agent discovery."""
from datetime import UTC, datetime
from dataclasses import asdict
import uuid
import structlog
from pydantic import TypeAdapter, ValidationError
from sqlalchemy.orm import Session
from app.models.asset import Asset
from app.models.account import Account
from app.collectors.base import CollectionResult, NormalizedPasswordPolicy
from fastapi import HTTPException
log = structlog.get_logger("adpct.policy")
POLICY_ADAPTER = TypeAdapter(NormalizedPasswordPolicy)


def ingest_agent_policies(db, asset, accounts, policies, job_id, partial=False):
    from app.models.enums import PolicyScope, PolicySource
    from app.models.password_policy import PasswordPolicy, AccountPolicyException, PasswordPolicyFinding
    from app.services.password_policy_rules import evaluate_policy
    now = datetime.now(UTC)
    by_name = {a.account_name: a for a in accounts}
    excluded = {"id", "asset_id", "job_id", "connector_agent_job_id", "platform", "created_at", "updated_at", "discovered_at",
                "policy_source", "policy_scope", "policy_name"}
    allowed = set(PasswordPolicy.__table__.columns.keys()) - excluded
    for data in policies:
        if not isinstance(data, dict):
            raise HTTPException(422, "Malformed password policy")
        try:
            normalized = asdict(POLICY_ADAPTER.validate_python(data))
            # Preserve key presence: absent fields in partial uploads are not observations.
            data = {key: normalized[key] for key in data if key in normalized}
            source = PolicySource(data["policy_source"])
            scope = PolicyScope(data["policy_scope"])
            name = data["policy_name"]
            if not isinstance(name, str) or len(name) > 255:
                raise ValueError()
        except (KeyError, ValueError, TypeError, ValidationError):
            raise HTTPException(422, "Invalid password policy identity") from None
        policy = db.query(PasswordPolicy).filter_by(asset_id=asset.id, policy_source=source, policy_name=name).first()
        if policy is None:
            policy = PasswordPolicy(asset_id=asset.id, platform=asset.platform, policy_source=source,
                policy_scope=scope, policy_name=name, discovered_at=now)
            db.add(policy)
        policy.policy_source = source
        policy.policy_scope = scope
        policy.policy_name = name
        for key in allowed:
            if key in data and (data[key] is not None or not (partial or data.get("collection_error"))):
                setattr(policy, key, data[key])
        policy.job_id = None
        policy.connector_agent_job_id = job_id
        policy.discovered_at = now
        db.flush()
        for entry in data.get("account_exceptions") or []:
            if not isinstance(entry, dict) or not isinstance(entry.get("exception_type"), str):
                raise HTTPException(422, "Invalid policy exception")
            account = by_name.get(entry.get("account_name"))
            if not account:
                raise HTTPException(422, "Policy exception references an uncollected account")
            exception = db.query(AccountPolicyException).filter_by(policy_id=policy.id,
                account_id=account.id, exception_type=entry["exception_type"]).first()
            if not exception:
                exception = AccountPolicyException(asset_id=asset.id, account_id=account.id,
                    policy_id=policy.id, exception_type=entry["exception_type"], discovered_at=now)
                db.add(exception)
            exception.evidence = {**(entry.get("evidence") or {}), "connector_agent_job_id": str(job_id)}
        db.flush()
        if not partial and not data.get("collection_error"):
            db.query(PasswordPolicyFinding).filter_by(policy_id=policy.id).delete()
            for finding in evaluate_policy(policy, list(policy.exceptions)):
                db.add(finding)
    db.flush()

def _upsert_password_policies(
    db: Session,
    asset: Asset,
    accounts: list[Account],
    result: "CollectionResult",
    job_id: uuid.UUID,
) -> int:
    """Persist normalized password policies from a scan result.

    For each NormalizedPasswordPolicy in result.password_policies:
      1. Find-or-create PasswordPolicy by (asset_id, policy_source, policy_name).
      2. Update all fields and link to the discovery job.
      3. Create/update AccountPolicyException rows for per-account deviations.
      4. Delete stale findings and re-run the rules engine.

    Returns the count of policies upserted.
    """
    from app.models.enums import PolicyScope, PolicySource
    from app.models.password_policy import (
        AccountPolicyException,
        PasswordPolicy,
        PasswordPolicyFinding,
    )
    from app.services.password_policy_rules import evaluate_policy

    now = datetime.now(UTC)
    upserted = 0

    for np in result.password_policies:
        try:
            # Coerce string values to enums (collectors emit string values)
            try:
                p_source = PolicySource(np.policy_source)
            except ValueError:
                p_source = PolicySource.unknown
            try:
                p_scope = PolicyScope(np.policy_scope)
            except ValueError:
                p_scope = PolicyScope.host

            # ── Find-or-create ────────────────────────────────────────────
            pol = (
                db.query(PasswordPolicy)
                .filter(
                    PasswordPolicy.asset_id == asset.id,
                    PasswordPolicy.policy_source == p_source,
                    PasswordPolicy.policy_name == (np.policy_name or ""),
                )
                .first()
            )
            if pol is None:
                pol = PasswordPolicy(asset_id=asset.id, discovered_at=now)
                db.add(pol)

            pol.job_id = job_id
            pol.connector_agent_job_id = None
            pol.platform = asset.platform
            pol.policy_source = p_source
            pol.policy_scope = p_scope
            pol.policy_name = np.policy_name or ""
            partial = not getattr(result, "entitlements_complete", True) or bool(np.collection_error)
            for key, value in asdict(np).items():
                if key in {"policy_source", "policy_scope", "policy_name"}:
                    continue
                if key in PasswordPolicy.__table__.columns and (value is not None or not partial):
                    setattr(pol, key, value)
            db.flush()

            # ── Account exceptions ────────────────────────────────────────
            # Build name→Account lookup from the accounts collected this scan.
            acc_by_name: dict[str, Account] = {a.account_name: a for a in accounts}

            for exc_data in (np.account_exceptions or []):
                acc_obj = acc_by_name.get(exc_data.account_name)
                acc_id = acc_obj.id if acc_obj else None

                # Find or create by (policy_id, account_id OR account_name in evidence, exception_type)
                existing_exc = None
                if acc_id is not None:
                    existing_exc = (
                        db.query(AccountPolicyException)
                        .filter(
                            AccountPolicyException.policy_id == pol.id,
                            AccountPolicyException.account_id == acc_id,
                            AccountPolicyException.exception_type == exc_data.exception_type,
                        )
                        .first()
                    )

                if existing_exc is None:
                    exc_row = AccountPolicyException(
                        asset_id=asset.id,
                        account_id=acc_id,
                        policy_id=pol.id,
                        exception_type=exc_data.exception_type,
                        evidence={**exc_data.evidence, "account_name": exc_data.account_name},
                        discovered_at=now,
                    )
                    db.add(exc_row)
                else:
                    existing_exc.evidence = {
                        **exc_data.evidence,
                        "account_name": exc_data.account_name,
                    }
            db.flush()

            # ── Re-run rules engine ───────────────────────────────────────
            if not partial:
                exceptions = list(pol.exceptions)
                db.query(PasswordPolicyFinding).filter(
                    PasswordPolicyFinding.policy_id == pol.id
                ).delete()
                for finding in evaluate_policy(pol, exceptions):
                    db.add(finding)
            db.flush()

            upserted += 1
            log.info(
                "policy.upserted",
                asset_id=str(asset.id),
                policy_name=np.policy_name,
                policy_source=np.policy_source,
            )
        except Exception as exc:
            log.warning(
                "policy.upsert_failed",
                asset_id=str(asset.id),
                policy_name=getattr(np, "policy_name", "?"),
                error=str(exc),
            )

    return upserted
