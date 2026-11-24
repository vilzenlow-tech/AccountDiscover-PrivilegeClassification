"""Unix parser and live account-enumeration safety tests."""
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.collectors import get_collector
from app.collectors._unix_parsers import (
    merge_login_evidence,
    parse_authlog_last,
    parse_lastlog,
    parse_lastlog_line,
    parse_shadow_line,
    parse_wtmp_last,
    shadow_days_to_datetime,
)
from app.collectors.base import Credential, Target
from app.models.account import Account
from app.models.asset import Asset
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    Platform,
    PrincipalType,
    PrivilegeClass,
)
from app.services.lifecycle import (
    PriorState,
    collection_is_authoritative,
    record_lifecycle_events,
)


def test_lastlog_line_with_timezone():
    user, dt, never = parse_lastlog_line(
        "jdoe   pts/0   10.0.12.5   Wed Apr 22 16:11:08 +0000 2026"
    )
    assert user == "jdoe"
    assert never is False
    assert dt == datetime(2026, 4, 22, 16, 11, 8, tzinfo=UTC)


def test_lastlog_line_without_timezone_assumes_utc():
    user, dt, never = parse_lastlog_line("jdoe pts/0 10.0.12.5 Wed Apr 22 16:11:08 2026")
    assert dt == datetime(2026, 4, 22, 16, 11, 8, tzinfo=UTC)


def test_lastlog_never_logged_in():
    user, dt, never = parse_lastlog_line("tomcat                     **Never logged in**")
    assert (user, dt, never) == ("tomcat", None, True)


def test_lastlog_header_skipped():
    user, _, _ = parse_lastlog_line("Username         Port     From             Latest")
    assert user is None


def test_lastlog_full_output():
    text = (
        "Username         Port     From             Latest\n"
        "root                                       **Never logged in**\n"
        "jdoe             pts/0    10.0.12.5        Wed Apr 22 16:11:08 +0000 2026\n"
    )
    result = parse_lastlog(text)
    assert result["root"] == (None, True)
    assert result["jdoe"][0].year == 2026


def test_wtmp_last_full_output_parses_latest_login():
    text = (
        "root     pts/0        192.168.7.10     Sun Jun 28 22:55:12 2026 - Sun Jun 28 23:01:02 2026  (00:05)\n"
        "root     pts/1        192.168.7.11     Thu Jun 11 18:36:20 2026 - Thu Jun 11 18:40:01 2026  (00:03)\n"
        "wtmp begins Thu Jun 11 17:00:00 2026\n"
    )
    result = parse_wtmp_last(text)
    assert result["root"] == datetime(2026, 6, 28, 22, 55, 12, tzinfo=UTC)


def test_wtmp_evidence_overrides_stale_lastlog():
    lastlog = {"root": (datetime(2026, 6, 11, 18, 36, 20, tzinfo=UTC), False)}
    wtmp = {"root": datetime(2026, 6, 28, 22, 55, 12, tzinfo=UTC)}
    merged = merge_login_evidence(lastlog, wtmp)
    assert merged["root"] == (datetime(2026, 6, 28, 22, 55, 12, tzinfo=UTC), False, "wtmp")


def test_authlog_su_session_counts_as_account_activity():
    text = "Jun 28 22:58:01 rhel su[1234]: pam_unix(su-l:session): session opened for user root(uid=0) by admin(uid=1000)"
    result = parse_authlog_last(text, now=datetime(2026, 6, 28, 15, 0, 0, tzinfo=UTC), tz_offset="+0800")
    assert result["root"] == datetime(2026, 6, 28, 14, 58, 1, tzinfo=UTC)


def test_wtmp_uses_host_timezone_offset_when_available():
    text = "root     pts/0        192.168.7.10     Sun Jun 28 22:55:12 2026 - Sun Jun 28 23:01:02 2026  (00:05)"
    result = parse_wtmp_last(text, tz_offset="+0800")
    assert result["root"] == datetime(2026, 6, 28, 14, 55, 12, tzinfo=UTC)


def test_authlog_evidence_overrides_wtmp_when_newer():
    lastlog = {"root": (datetime(2026, 6, 11, 18, 36, 20, tzinfo=UTC), False)}
    wtmp = {"root": datetime(2026, 6, 11, 18, 36, 20, tzinfo=UTC)}
    authlog = {"root": datetime(2026, 6, 28, 22, 58, 1, tzinfo=UTC)}
    merged = merge_login_evidence(lastlog, wtmp, authlog)
    assert merged["root"] == (datetime(2026, 6, 28, 22, 58, 1, tzinfo=UTC), False, "authlog")


def test_shadow_days_to_datetime():
    # 1970-01-01 + 20000 days = 2024-10-04
    assert shadow_days_to_datetime("20000") == datetime(2024, 10, 4, tzinfo=UTC)
    assert shadow_days_to_datetime("") is None
    assert shadow_days_to_datetime("0") is None
    assert shadow_days_to_datetime("-1") is None
    assert shadow_days_to_datetime("garbage") is None


def test_shadow_locked_account():
    e = parse_shadow_line("svc1:!$6$abc$hash:20000:90::")
    assert e.password_status == "locked"
    assert e.password_last_changed == datetime(2024, 10, 4, tzinfo=UTC)
    assert e.max_days == 90
    assert e.never_expires is False


def test_shadow_disabled_variants():
    assert parse_shadow_line("daemon:*:20000:::").password_status == "disabled"
    assert parse_shadow_line("newuser:!!:20000:::").password_status == "disabled"


def test_shadow_active_never_expires():
    e = parse_shadow_line("oracle:$6$abc$hash:20000:99999::")
    assert e.password_status == "active"
    assert e.never_expires is True
    assert e.max_days is None


def test_shadow_account_expiry():
    e = parse_shadow_line("temp:$6$abc$hash:20000:90:20100")
    assert e.account_expires_at == shadow_days_to_datetime("20100")


def test_shadow_malformed_line_returns_none():
    assert parse_shadow_line("garbage-no-colons") is None


SSH_MIXED_ACCOUNT_CASES = [
    (
        platform,
        "root:x:0:0:root:/root:/bin/bash\n",
        "alice:x:not-a-uid:1000:Alice:/home/alice:/bin/bash\n",
    )
    for platform in (
        Platform.rhel,
        Platform.centos,
        Platform.ubuntu,
        Platform.sles,
        Platform.solaris,
    )
] + [
    (
        Platform.aix,
        "root: id=0 account_locked=false groups=system roles=SecAdmin\n",
        "alice: account_locked=false groups=staff roles=\n",
    ),
    (
        Platform.aix,
        "root: id=0 account_locked=false groups=system roles=SecAdmin\n",
        ": id=1000 account_locked=false groups=staff roles=\n",
    ),
    (
        Platform.hpux,
        "root:*:0:3:Super-User:/:/usr/bin/sh\n",
        "alice:*:not-a-uid:100:Alice:/home/alice:/usr/bin/sh\n",
    ),
]


def _live_account_target(platform, *, selected=True):
    collector = get_collector(platform)
    return Target(
        asset_id="asset",
        hostname="host",
        ip_address=None,
        instance=None,
        port=None,
        platform=platform,
        selected_probe_keys=(
            frozenset(collector.account_enumeration_probes) if selected else None
        ),
    )


def _install_ssh_result(monkeypatch, *, stdout):
    from app.collectors import _ssh

    class FakeSSHRunner:
        observed_fingerprint = "fingerprint"

        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def _is_account_command(self, command):
            return (
                command == "getent passwd"
                or command.startswith("lsuser ")
                or command.startswith("cat /etc/passwd")
            )

        def run(self, command):
            return stdout if self._is_account_command(command) else ""

        def run_result(self, command):
            return SimpleNamespace(
                stdout=self.run(command),
                stderr="",
                exit_code=0,
            )

    monkeypatch.setattr(_ssh, "SSHRunner", FakeSSHRunner)


@pytest.mark.xfail(strict=True, reason="Task 3: enumeration completeness on the shared live path")
@pytest.mark.usefixtures("offline_delegated_live_path")
@pytest.mark.parametrize(
    ("platform", "valid_output", "malformed_output"),
    SSH_MIXED_ACCOUNT_CASES,
    ids=[platform.value for platform, _, _ in SSH_MIXED_ACCOUNT_CASES],
)
def test_mixed_valid_and_malformed_live_ssh_output_is_incomplete(
    monkeypatch,
    platform,
    valid_output,
    malformed_output,
):
    _install_ssh_result(monkeypatch, stdout=valid_output + malformed_output)
    collector = get_collector(platform)

    result = collector.collect_live(
        _live_account_target(platform),
        Credential(username="reader", auth_method="password", secret="secret"),
    )

    assert [account.account_name for account in result.accounts] == ["root"]
    assert result.account_enumeration_complete is False
    assert collection_is_authoritative(
        {"probes": list(collector.account_enumeration_probes)},
        collector.account_enumeration_probes,
        result.probes,
        account_enumeration_complete=result.account_enumeration_complete,
    ) is False


@pytest.mark.xfail(strict=True, reason="Task 3: enumeration completeness on the shared live path")
@pytest.mark.usefixtures("offline_delegated_live_path")
def test_rhel_full_live_mixed_output_is_incomplete(monkeypatch):
    _install_ssh_result(
        monkeypatch,
        stdout=(
            "root:x:0:0:root:/root:/bin/bash\n"
            "alice:x:not-a-uid:1000:Alice:/home/alice:/bin/bash\n"
        ),
    )
    collector = get_collector(Platform.rhel)

    result = collector.collect_live(
        _live_account_target(Platform.rhel, selected=False),
        Credential(username="reader", auth_method="password", secret="secret"),
    )

    assert [account.account_name for account in result.accounts] == ["root"]
    assert result.account_enumeration_complete is False


@pytest.mark.xfail(strict=True, reason="Task 3: enumeration completeness on the shared live path")
@pytest.mark.usefixtures("offline_delegated_live_path")
def test_mixed_live_output_cannot_emit_destructive_lifecycle_event(
    db_session,
    monkeypatch,
):
    _install_ssh_result(
        monkeypatch,
        stdout=(
            "root:x:0:0:root:/root:/bin/bash\n"
            "alice:x:not-a-uid:1000:Alice:/home/alice:/bin/bash\n"
        ),
    )
    collector = get_collector(Platform.ubuntu)
    result = collector.collect_live(
        _live_account_target(Platform.ubuntu),
        Credential(username="reader", auth_method="password", secret="secret"),
    )
    authoritative = collection_is_authoritative(
        {"probes": ["getent_passwd"]},
        collector.account_enumeration_probes,
        result.probes,
        account_enumeration_complete=result.account_enumeration_complete,
    )

    asset = Asset(hostname="mixed-live-output", platform=Platform.ubuntu)
    alice = Account(
        asset=asset,
        platform=Platform.ubuntu,
        source_type="linux_local",
        account_name="alice",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.non_privileged,
        lifecycle_state="present",
        discovered_at=datetime.now(UTC),
    )
    root = Account(
        asset=asset,
        platform=Platform.ubuntu,
        source_type="linux_local",
        account_name="root",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.built_in,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.full_admin,
        lifecycle_state="present",
        discovered_at=datetime.now(UTC),
    )
    db_session.add_all([asset, alice, root])
    db_session.flush()

    counts = record_lifecycle_events(
        db_session,
        asset=asset,
        accounts=[root],
        prior=PriorState(
            known={("alice", AuthSource.local): None},
            previously_gone=set(),
        ),
        job_id=None,
        job_target_id=None,
        collection_mode="live",
        probe_selection_active=True,
        enumeration_authoritative=authoritative,
        account_enumeration_complete=result.account_enumeration_complete,
        is_first_scan=False,
        now=datetime.now(UTC),
    )

    assert authoritative is False
    assert counts.get("disappeared", 0) == 0
    assert alice.lifecycle_state == "present"
