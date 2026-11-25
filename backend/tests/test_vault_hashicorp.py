"""HashiCorp Vault KV v2 provider: AppRole login + KV v2 read, fully offline."""
from __future__ import annotations

import json
import os

import httpx
import pytest

from app.config import Settings
from app.services.vault import HashiCorpVaultProvider, parse_hashicorp_ref

REF = "vault://secret/adpct/rhel-ssh"
SECRET = "s3cr3t"
ROLE_ID = "role-id-value"
SECRET_ID = "secret-id-value"


@pytest.mark.parametrize(
    "ref,expected",
    [
        ("vault://secret/adpct/rhel-ssh", ("secret", "adpct/rhel-ssh", "password")),
        ("vault://kv/team/db#token", ("kv", "team/db", "token")),
    ],
)
def test_parse_valid_refs(ref, expected):
    assert parse_hashicorp_ref(ref) == expected


@pytest.mark.parametrize(
    "ref",
    ["vault://secret", "vault://secret/", "vault:/secret/x", "vault://secret/x#", "local/x"],
)
def test_parse_rejects_malformed(ref):
    with pytest.raises(ValueError):
        parse_hashicorp_ref(ref)


@pytest.mark.parametrize(
    "ref",
    [
        "vault://secret/../../sys/mounts",
        "vault://secret/a/../../../auth/token/lookup-self",
        "vault://secret/./x",
        "vault://secret/a/..",
        "vault://../adpct/x",
        "vault://./adpct/x",
        "vault://secret/a//b",
        "vault://secret//a",
        "vault://secret/a/",
        "vault://secret/x?list=true",
        "vault://sec?ret/x",
        "vault://secret/%2e%2e/sys",
        "vault://sec%2fret/x",
        "vault://secret/a b",
        "vault://secret/a\tb",
        "vault://secret/a\nb",
        "vault://secret/a\x00b",
        "vault://sec ret/x",
    ],
)
def test_parse_rejects_traversal_and_url_syntax(ref):
    with pytest.raises(ValueError):
        parse_hashicorp_ref(ref)


class FakeClock:
    def __init__(self) -> None:
        self.t = 1_000_000.0

    def advance(self, seconds: float) -> None:
        self.t += seconds

    def __call__(self) -> float:
        return self.t


class MockVault:
    """Records calls and answers like Vault would."""

    def __init__(self, *, lease_seconds=3600, read_status=200, read_body=None, login_status=200):
        self.calls: list[str] = []
        self.requests: list[httpx.Request] = []
        self.login_count = 0
        self.lease_seconds = lease_seconds
        self.read_status = read_status
        self.read_body = read_body
        self.login_status = login_status
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        self.calls.append(f"{request.method} {request.url.path}")
        if request.url.path == "/v1/auth/approle/login":
            self.login_count += 1
            if self.login_status != 200:
                return httpx.Response(self.login_status, json={"errors": ["body-of-login"]})
            return httpx.Response(
                200,
                json={
                    "auth": {
                        "client_token": f"tok-{self.login_count}",
                        "lease_duration": self.lease_seconds,
                    }
                },
            )
        if self.read_status != 200:
            return httpx.Response(self.read_status, json=self.read_body or {"errors": ["body"]})
        if request.url.path == "/v1/secret/data/adpct/rhel-ssh":
            return httpx.Response(
                200, json={"data": {"data": {"password": SECRET, "token": "tkn"}}}
            )
        return httpx.Response(404, json={"errors": []})


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def settings(tmp_path) -> Settings:
    role = tmp_path / "role_id"
    role.write_text(ROLE_ID + "\n")
    sid = tmp_path / "secret_id"
    sid.write_text(SECRET_ID + "\n")
    return Settings(
        APP_ENV="test",
        VAULT_ADDR="https://vault.test:8200",
        VAULT_APPROLE_ROLE_ID_FILE=str(role),
        VAULT_APPROLE_SECRET_ID_FILE=str(sid),
    )


@pytest.fixture
def make_provider(settings, clock):
    def _make(vault: MockVault, **overrides) -> HashiCorpVaultProvider:
        s = settings.model_copy(update=overrides) if overrides else settings
        p = HashiCorpVaultProvider(settings=s, transport=vault.transport)
        p._now = clock  # test seam
        return p

    return _make


@pytest.fixture
def mock_vault():
    return MockVault()


def test_resolve_logs_in_with_approle_and_reads_kv2(mock_vault, make_provider):
    assert make_provider(mock_vault).resolve(REF) == SECRET
    assert mock_vault.calls == [
        "POST /v1/auth/approle/login",
        "GET /v1/secret/data/adpct/rhel-ssh",
    ]
    login = mock_vault.requests[0]
    assert json.loads(login.content) == {"role_id": ROLE_ID, "secret_id": SECRET_ID}
    assert mock_vault.requests[1].headers["X-Vault-Token"] == "tok-1"
    assert "X-Vault-Namespace" not in mock_vault.requests[1].headers


def test_resolve_custom_key_and_namespace(mock_vault, make_provider):
    p = make_provider(mock_vault, vault_namespace="team-a")
    assert p.resolve(REF + "#token") == "tkn"
    assert all(r.headers["X-Vault-Namespace"] == "team-a" for r in mock_vault.requests)


def test_token_reused_until_near_expiry_then_renewed(clock, make_provider):
    mock_vault = MockVault(lease_seconds=120)
    p = make_provider(mock_vault)
    p.resolve(REF)
    clock.advance(30)
    p.resolve(REF)
    assert mock_vault.login_count == 1
    clock.advance(40)  # within 60 s of expiry
    p.resolve(REF)
    assert mock_vault.login_count == 2


def test_403_relogs_once_then_permission_error(make_provider):
    vault = MockVault(read_status=403)
    with pytest.raises(PermissionError, match="vault://secret/adpct/rhel-ssh"):
        make_provider(vault).resolve(REF)
    assert vault.login_count == 2
    assert vault.calls.count("GET /v1/secret/data/adpct/rhel-ssh") == 2


def test_403_then_success_after_relogin(settings, clock):
    state = {"reads": 0, "logins": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/auth/approle/login":
            state["logins"] += 1
            return httpx.Response(
                200, json={"auth": {"client_token": f"t{state['logins']}", "lease_duration": 3600}}
            )
        state["reads"] += 1
        if request.headers["X-Vault-Token"] == "t1":
            return httpx.Response(403, json={"errors": ["permission denied"]})
        return httpx.Response(200, json={"data": {"data": {"password": SECRET}}})

    p = HashiCorpVaultProvider(settings=settings, transport=httpx.MockTransport(handler))
    p._now = clock
    assert p.resolve(REF) == SECRET
    assert state == {"reads": 2, "logins": 2}


def test_missing_path_and_missing_key_are_lookup_errors(mock_vault, make_provider):
    with pytest.raises(LookupError, match="vault://secret/nope"):
        make_provider(mock_vault).resolve("vault://secret/nope")
    with pytest.raises(LookupError, match="vault://secret/adpct/rhel-ssh#nokey"):
        make_provider(mock_vault).resolve("vault://secret/adpct/rhel-ssh#nokey")


def test_malformed_ref_is_value_error(mock_vault, make_provider):
    with pytest.raises(ValueError):
        make_provider(mock_vault).resolve("vault://secret")


def test_unreachable_is_connection_error(settings):
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("dial failed")

    p = HashiCorpVaultProvider(settings=settings, transport=httpx.MockTransport(boom))
    with pytest.raises(ConnectionError, match="HashiCorp Vault unreachable"):
        p.resolve(REF)


def test_login_rejected_is_permission_error_naming_ref(make_provider):
    vault = MockVault(login_status=400)
    with pytest.raises(PermissionError, match="vault://secret/adpct/rhel-ssh") as exc:
        make_provider(vault).resolve(REF)
    assert "body-of-login" not in str(exc.value)


def test_errors_never_contain_secret_or_body(make_provider):
    body = {"errors": ["body"], "data": {"data": {"password": SECRET}}}
    for status in (500, 503, 418):
        vault = MockVault(read_status=status, read_body=body)
        with pytest.raises(Exception) as exc:
            make_provider(vault).resolve(REF)
        text = str(exc.value)
        assert SECRET not in text and "body" not in text
        assert REF in text
        assert ROLE_ID not in text and SECRET_ID not in text


@pytest.mark.integration
def test_real_dev_server_roundtrip(tmp_path):
    addr = os.environ.get("VAULT_TEST_ADDR")
    if not addr:
        pytest.skip("VAULT_TEST_ADDR not set")
    role_id = os.environ.get("VAULT_TEST_ROLE_ID")
    secret_id = os.environ.get("VAULT_TEST_SECRET_ID")
    ref = os.environ.get("VAULT_TEST_REF")
    expected = os.environ.get("VAULT_TEST_EXPECTED")
    if not (role_id and secret_id and ref and expected):
        pytest.skip("VAULT_TEST_ROLE_ID/SECRET_ID/REF/EXPECTED not set")
    (tmp_path / "r").write_text(role_id)
    (tmp_path / "s").write_text(secret_id)
    s = Settings(
        APP_ENV="test",
        VAULT_ADDR=addr,
        VAULT_APPROLE_ROLE_ID_FILE=str(tmp_path / "r"),
        VAULT_APPROLE_SECRET_ID_FILE=str(tmp_path / "s"),
    )
    assert HashiCorpVaultProvider(settings=s).resolve(ref) == expected


def test_request_path_is_exactly_kv2_data_path(mock_vault, make_provider):
    make_provider(mock_vault).resolve(REF)
    read = mock_vault.requests[1]
    assert read.url.path == "/v1/secret/data/adpct/rhel-ssh"
    assert read.url.query == b""


def test_segments_are_percent_encoded(make_provider):
    vault = MockVault()
    p = make_provider(vault)
    with pytest.raises(LookupError):
        p.resolve("vault://secret/caf\u00e9/x:y")
    assert vault.requests[1].url.raw_path == b"/v1/secret/data/caf%C3%A9/x%3Ay"


@pytest.mark.parametrize("env", ["uat", "staging", "production"])
@pytest.mark.parametrize("addr", ["http://vault.test:8200", None, ""])
def test_production_like_env_requires_https(settings, env, addr):
    s = settings.model_copy(update={"env": env, "vault_addr": addr})
    with pytest.raises(RuntimeError, match="VAULT_ADDR"):
        HashiCorpVaultProvider(settings=s)


@pytest.mark.parametrize("env", ["uat", "staging", "production"])
def test_production_like_env_accepts_https(settings, env):
    s = settings.model_copy(update={"env": env})
    assert HashiCorpVaultProvider(settings=s) is not None


@pytest.mark.parametrize("env", ["development", "test"])
def test_http_allowed_in_dev_and_test(settings, env):
    s = settings.model_copy(update={"env": env, "vault_addr": "http://127.0.0.1:8200"})
    assert HashiCorpVaultProvider(settings=s) is not None


def test_cacert_builds_real_client_without_warning(settings):
    import warnings

    import certifi

    s = settings.model_copy(update={"vault_cacert": certifi.where()})
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert HashiCorpVaultProvider(settings=s) is not None


def test_missing_cacert_raises_clear_error(settings, tmp_path):
    s = settings.model_copy(update={"vault_cacert": str(tmp_path / "nope.pem")})
    with pytest.raises(RuntimeError, match="VAULT_CACERT"):
        HashiCorpVaultProvider(settings=s)
