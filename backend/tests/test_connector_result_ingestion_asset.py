"""Agent result asset identity must survive duplicate hostnames."""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

import app.models  # noqa: F401 - register mapped tables
from app.db import Base
from app.models.asset import Asset
from app.models.enums import Platform
from app.services.connector_result_ingestion import _claim_connector_targets, _upsert_asset


def test_agent_result_uses_asset_id_when_hostname_is_ambiguous():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        first = Asset(hostname="192.168.7.130", platform=Platform.mongodb, discovery_enabled=True)
        rhel = Asset(hostname="192.168.7.130", platform=Platform.rhel, discovery_enabled=True)
        db.add_all([first, rhel])
        db.flush()

        # Resolution and payload application are split so the payload is only
        # applied to the claimed (row-locked) asset; exercise the claim path.
        [(_, chosen)] = _claim_connector_targets(db, [{
            "status": "success",
            "asset_id": str(rhel.id), "hostname": "192.168.7.130",
            "ip_address": "192.168.7.130", "platform": "rhel",
        }])

        assert chosen.id == rhel.id
        assert chosen.connection_type == "connector_agent"
        assert first.platform == Platform.mongodb
        assert first.connection_type is None
    engine.dispose()


def test_agent_result_rejects_invalid_or_mismatched_asset_id():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        rhel = Asset(hostname="192.168.7.130", platform=Platform.rhel, discovery_enabled=True)
        db.add(rhel)
        db.flush()

        with pytest.raises(ValueError, match="platform does not match"):
            _upsert_asset(db, {"asset_id": str(rhel.id), "hostname": rhel.hostname, "platform": "mongodb"})
        with pytest.raises(ValueError, match="unknown asset_id"):
            _upsert_asset(db, {"asset_id": str(uuid.uuid4()), "hostname": rhel.hostname, "platform": "rhel"})
    engine.dispose()
