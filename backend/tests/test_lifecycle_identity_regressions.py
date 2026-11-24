"""Identity and risk regressions from the Plan 1 final review."""

import os
import subprocess
import sys

import pytest

from app.models.enums import AuthSource, EventRisk
from app.services.lifecycle import diff_accounts, event_risk

LOCAL = AuthSource.local
ALICE = ("alice", LOCAL)


@pytest.mark.parametrize(
    ("criticality", "environment"),
    [
        ("critical", "development"),
        ("CRITICAL", "development"),
        ("crit", "development"),
        ("low", "production"),
        ("low", "PRODUCTION"),
        ("low", "prod"),
    ],
)
def test_risk_accepts_canonical_product_labels_and_legacy_aliases(criticality, environment):
    """Changing either accepted label set would understate high-value assets."""
    assert event_risk(True, criticality, environment) == EventRisk.critical
    assert event_risk(False, criticality, environment) == EventRisk.medium


def test_changed_stable_native_id_is_identity_replacement_not_noop():
    """Overwriting SID-A with SID-B must remain visible as a replacement."""
    diff = diff_accounts(
        {ALICE: "SID-B"},
        {ALICE: "SID-A"},
        set(),
        detect_renames=True,
    )

    assert diff.replaced == {ALICE}
    assert diff.created == set()
    assert diff.disappeared == set()
    assert diff.reappeared == set()


def test_reused_key_with_new_native_id_is_not_reappearance():
    """A new principal reusing a disappeared name must not inherit the old identity."""
    diff = diff_accounts(
        {ALICE: "SID-B"},
        {ALICE: "SID-A"},
        {ALICE},
        detect_renames=True,
    )

    assert diff.replaced == {ALICE}
    assert diff.reappeared == set()


def test_duplicate_native_id_rename_pairing_is_deterministic():
    """Set iteration order must not decide which historical identity was renamed."""
    program = """
from app.models.enums import AuthSource
from app.services.lifecycle import diff_accounts
local = AuthSource.local
diff = diff_accounts(
    {('new', local): 'SID-1'},
    {('z', local): 'SID-1', ('a', local): 'SID-1'},
    set(),
    detect_renames=True,
)
print(diff.renamed[0][0][0])
"""
    paired_names = {
        subprocess.run(
            [sys.executable, "-c", program],
            check=True,
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONHASHSEED": str(seed)},
        ).stdout.strip()
        for seed in range(1, 9)
    }

    assert paired_names == {"a"}
