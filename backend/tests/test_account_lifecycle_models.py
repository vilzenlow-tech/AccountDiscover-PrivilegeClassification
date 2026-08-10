"""Lifecycle schema contracts shared by later detection and review work."""
import ast
from pathlib import Path

from app.api.v1 import dashboard
from app.models.account import Account
from app.models.account_lifecycle import AccountLifecycleEvent, ExpectedAccountRule
from app.models.enums import (
    PLATFORM_SCOPE,
    PRIVILEGED_CLASSES,
    EventDisposition,
    EventRisk,
    LifecycleEventType,
    Platform,
    PrivilegeClass,
)


def test_lifecycle_models_preserve_auditable_event_defaults_and_account_state():
    """A missing stable ID/state or pending disposition loses lifecycle auditability."""
    assert Account.__table__.c.native_id.type.length == 255
    assert Account.__table__.c.lifecycle_state.default.arg == "present"
    assert AccountLifecycleEvent.__table__.c.disposition.default.arg is EventDisposition.pending
    assert next(iter(AccountLifecycleEvent.__table__.c.account_id.foreign_keys)).ondelete == "SET NULL"
    assert ExpectedAccountRule.__table__.c.active.default.arg is True


def test_lifecycle_definitions_centralize_scope_and_privileged_membership():
    """A divergent list could classify sensitive non-admin accounts inconsistently."""
    assert LifecycleEventType.renamed.value == "renamed"
    assert EventRisk.critical.value == "critical"
    assert PLATFORM_SCOPE[Platform.windows] == "os"
    assert PrivilegeClass.sensitive_non_admin not in PRIVILEGED_CLASSES
    assert PrivilegeClass.full_admin in PRIVILEGED_CLASSES


def test_dashboard_metrics_share_the_only_privileged_classes_definition():
    definitions = []
    app_root = Path(__file__).parents[1] / "app"
    for source_path in app_root.rglob("*.py"):
        tree = ast.parse(source_path.read_text())
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == "PRIVILEGED_CLASSES"
            ):
                definitions.append(source_path)
            if isinstance(node, ast.Assign):
                names = [target.id for target in node.targets if isinstance(target, ast.Name)]
                if "PRIVILEGED_CLASSES" in names:
                    definitions.append(source_path)

    assert definitions == [app_root / "models" / "enums.py"]
    assert dashboard.PRIVILEGED_CLASSES is PRIVILEGED_CLASSES
    assert PrivilegeClass.privileged_service in dashboard.PRIVILEGED_CLASSES
    assert PrivilegeClass.sensitive_non_admin not in dashboard.PRIVILEGED_CLASSES
