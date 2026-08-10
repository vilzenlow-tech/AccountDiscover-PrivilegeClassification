"""Lifecycle schema contracts shared by later detection and review work."""

from app.models.account import Account
from app.models.account_lifecycle import AccountLifecycleEvent, ExpectedAccountRule
from app.models.enums import (
    EventDisposition,
    EventRisk,
    LifecycleEventType,
    PLATFORM_SCOPE,
    PRIVILEGED_CLASSES,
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
