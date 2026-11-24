"""Platform-native account identifier collection tests."""
from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401  # Register all ORM tables before create_all.
from app.collectors.base import CollectionResult, NormalizedAccount, Target
from app.collectors.mssql import MSSQLCollector
from app.collectors.oracle_db import OracleDBCollector
from app.collectors.postgresql import PostgreSQLCollector
from app.collectors.windows import WindowsCollector
from app.db import Base
from app.models.account import Account
from app.models.asset import Asset
from app.models.enums import Platform
from app.services.scan_service import _upsert_accounts


def _target(platform: Platform) -> Target:
    return Target(
        asset_id="00000000-0000-0000-0000-000000000001",
        hostname=f"mock-{platform.value}",
        ip_address=None,
        instance=None,
        port=None,
        platform=platform,
        options={},
    )


def test_normalized_account_defaults_native_id_to_none():
    account = NormalizedAccount(account_name="x", source_type="t")

    assert account.native_id is None


def test_windows_mock_local_users_carry_sid_as_native_id():
    result = WindowsCollector().collect_mock(_target(Platform.windows))
    local = [
        account
        for account in result.accounts
        if account.source_type in ("windows_local", "windows_builtin")
    ]

    assert local, "expected local accounts in the Windows mock"
    assert all(
        account.native_id and account.native_id.startswith("S-1-5-21-")
        for account in local
    )


def test_windows_domain_gmsa_and_computer_principals_carry_sid_as_native_id():
    result = WindowsCollector().collect_mock(_target(Platform.windows))
    sid_principals = [
        account
        for account in result.accounts
        if account.source_type in {"windows_domain", "windows_gmsa", "windows_computer"}
        and (account.evidence_summary or {}).get("sid")
    ]

    assert sid_principals, "mock must cover SID-backed non-local Windows principals"
    assert all(
        account.native_id == account.evidence_summary["sid"]
        for account in sid_principals
    )


def test_database_mocks_map_platform_native_identifiers():
    oracle = OracleDBCollector().collect_mock(_target(Platform.oracle_db))
    mssql = MSSQLCollector().collect_mock(_target(Platform.mssql))
    postgresql = PostgreSQLCollector().collect_mock(_target(Platform.postgresql))

    assert next(account for account in oracle.accounts if account.account_name == "SYS").native_id == "0"
    assert next(account for account in mssql.accounts if account.account_name == "sa").native_id == "0x01"
    assert next(account for account in postgresql.accounts if account.account_name == "postgres").native_id == "10"
    mssql_probe = next(probe for probe in mssql.probes if probe.probe_key == "server_principals")
    assert "AS sid_hex" in mssql_probe.command


def test_upsert_persists_native_id(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'native_id.db'}")
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False)
    session = Session()
    monkeypatch.setattr(
        "app.services.scan_service.get_settings",
        lambda: type("Settings", (), {"collector_mode": "mock"})(),
    )
    try:
        asset = Asset(hostname="native-id-test", platform=Platform.windows)
        session.add(asset)
        session.flush()

        rows, _ = _upsert_accounts(
            session,
            asset,
            CollectionResult(
                platform=Platform.windows,
                probes=[],
                accounts=[
                    NormalizedAccount(
                        account_name="local-user",
                        source_type="windows_local",
                        native_id="S-1-5-21-1234-5678-9012-1001",
                    )
                ],
            ),
        )

        account_id = rows[0].id
        session.commit()
        session.close()

        with Session() as reloaded_session:
            reloaded = reloaded_session.get(Account, account_id)
            assert reloaded is not None
            assert reloaded.native_id == "S-1-5-21-1234-5678-9012-1001"
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
