"""Shared backend test fixtures."""
import hashlib
import socket
from datetime import UTC, datetime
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


@pytest.fixture(autouse=True)
def isolated_client_ip(request, monkeypatch):
    """Give every test's TestClient its own peer address.

    The per-IP sign-in budget is keyed on the peer address, and the default
    TestClient peer is the same string for every test. Suites that share one
    database across tests would otherwise spend a single budget between them.
    An explicit ``client=`` argument is left alone.
    """
    from starlette.testclient import TestClient

    # Stable per-test value, so a rerun of the same test sees the same address.
    digest = hashlib.sha256(request.node.nodeid.encode()).digest()
    peer = f"10.{digest[0]}.{digest[1]}.{digest[2] or 1}"
    original = TestClient.__init__

    def init(self, *args, **kwargs):
        if len(args) < 10:  # ``client`` is the tenth parameter, after ``self``'s app
            kwargs.setdefault("client", (peer, 50000))
        original(self, *args, **kwargs)

    monkeypatch.setattr(TestClient, "__init__", init)


class _Freezer:
    """Frozen clock that only moves when a test calls ``tick``."""

    def __init__(self, traveller):
        self._traveller = traveller

    def tick(self, seconds=1):
        self._traveller.shift(seconds)


@pytest.fixture
def freezer():
    """Freeze wall-clock time at the current instant; advance with ``freezer.tick(n)``."""
    import time_machine

    with time_machine.travel(datetime.now(UTC), tick=False) as traveller:
        yield _Freezer(traveller)


class DelegatedLiveRunnerBlocked(RuntimeError):
    """A live-path test reached the shared SSH runner without installing a fake."""


@pytest.fixture
def offline_delegated_live_path(monkeypatch):
    """Keep backend live-path tests offline once they reach discovery-core.

    Backend ``collect_live`` delegates through ``app.collectors._portable`` to the
    shared engine, which builds ``CentralSSHRunner`` from
    ``adpct_discovery.transports.ssh.SSHRunner``. This swaps that runner for a
    sentinel that raises before any connection and refuses every socket
    connect/resolve. A test then installs its own offline fake runner over the
    sentinel; teardown fails the test if anything tried to reach the network.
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
