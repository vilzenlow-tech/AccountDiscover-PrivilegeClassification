"""Shared backend test fixtures."""
import socket
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401  # Register all ORM tables before create_all.
from app.db import Base


@pytest.fixture
def db_session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'lifecycle.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()
    Base.metadata.drop_all(engine)


class DelegatedLiveRunnerBlocked(RuntimeError):
    """The delegated live path reached the shared SSH runner (Task 3 retargets this)."""


@pytest.fixture
def offline_delegated_live_path(monkeypatch):
    """Keep backend live-path tests offline once they reach discovery-core.

    Backend ``collect_live`` delegates through ``app.collectors._portable`` to the
    shared engine, which builds ``CentralSSHRunner`` from
    ``adpct_discovery.transports.ssh.SSHRunner``. Tests that only fake the backend
    ``app.collectors._ssh`` runner would otherwise open real SSH sessions. This
    swaps the shared runner for a sentinel that raises before any connection and
    refuses every socket connect/resolve; teardown fails the test (even an xfail)
    if anything tried to reach the network.
    """
    from adpct_discovery.transports import ssh as shared_ssh

    network_attempts: list[str] = []

    class BlockedSharedSSHRunner:
        constructed = 0

        def __init__(self, *args, **kwargs):
            # Count on this class: the delegated path instantiates a subclass
            # (CentralSSHRunner), so type(self) would count on the wrong class.
            BlockedSharedSSHRunner.constructed += 1
            raise DelegatedLiveRunnerBlocked(
                "backend live test reached the shared discovery-core SSH runner"
            )

    def refuse(name):
        def blocked(*args, **kwargs):
            network_attempts.append(name)
            raise OSError(f"network access is blocked in this test: {name}")
        return blocked

    monkeypatch.setattr(shared_ssh, "SSHRunner", BlockedSharedSSHRunner)
    monkeypatch.setattr(socket, "getaddrinfo", refuse("getaddrinfo"))
    monkeypatch.setattr(socket, "create_connection", refuse("create_connection"))
    monkeypatch.setattr(socket.socket, "connect", refuse("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", refuse("socket.connect_ex"))
    yield SimpleNamespace(
        runner=BlockedSharedSSHRunner,
        attempts=network_attempts,
        blocked=DelegatedLiveRunnerBlocked,
    )
    assert network_attempts == [], f"live-path test attempted network access: {network_attempts}"
