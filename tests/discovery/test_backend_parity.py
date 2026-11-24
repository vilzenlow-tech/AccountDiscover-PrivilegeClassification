"""Central wrappers retain backend types while invoking the shared live engine."""
import sys
from pathlib import Path
from datetime import UTC, datetime
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"backend"))

@pytest.mark.parametrize("module,cls,platform",[("oracle_db","OracleDBCollector","oracle_db"),("mysql","MySQLCollector","mysql"),("mongodb","MongoCollector","mongodb"),("mssql","MSSQLCollector","mssql"),("postgresql","PostgreSQLCollector","postgresql"),("redis_db","RedisCollector","redis"),("rhel","RHELCollector","rhel"),("ubuntu","UbuntuCollector","ubuntu"),("solaris","SolarisCollector","solaris"),("aix","AIXCollector","aix"),("hpux","HPUXCollector","hpux")])
def test_backend_wrappers_delegate_and_preserve_types(monkeypatch,module,cls,platform):
    from app.collectors import _ssh
    from types import SimpleNamespace
    def unexpected(*args,**kwargs): raise AssertionError("Backend wrapper did not delegate to shared collector")
    for driver in ("oracledb","pymysql","pymssql","psycopg","redis","pymongo"):
        monkeypatch.setitem(sys.modules,driver,SimpleNamespace(connect=unexpected,Redis=unexpected,MongoClient=unexpected,cursors=SimpleNamespace(DictCursor=object),DatabaseError=RuntimeError))
    from app.collectors import _ssh
    monkeypatch.setattr(_ssh,"SSHRunner",unexpected)
    from importlib import import_module
    from app.collectors.base import Target,Credential,NormalizedAccount
    from app.models.enums import Platform,PrincipalType
    from adpct_discovery import runtime
    from adpct_discovery.contracts import CollectionResult,NormalizedAccount as SharedAccount,NormalizedEntitlement
    from adpct_discovery.enums import Platform as SharedPlatform,PrincipalType as SharedPrincipal
    class Collector:
        def collect_live(self,target,credential):
            assert credential.secret=="transient"
            shared=CollectionResult(SharedPlatform(platform),[],[SharedAccount("account","live",principal_type=SharedPrincipal.human,password_last_changed=datetime(2020,1,1,tzinfo=UTC),entitlements=[NormalizedEntitlement("role","reader",scope="database")])])
            # Even a shared result claiming completeness must not authorize
            # absence-based lifecycle events until Task 3 proves it end to end.
            shared.account_enumeration_complete=True
            return shared
    monkeypatch.setattr(runtime,"collector_for",lambda value:Collector())
    result=getattr(import_module("app.collectors."+module),cls)().collect_live(Target("a","host",None,None,None,Platform(platform)),Credential("audit","password","transient"))
    assert isinstance(result.accounts[0],NormalizedAccount)
    assert result.accounts[0].principal_type is PrincipalType.human
    assert result.accounts[0].password_last_changed.year==2020
    assert result.accounts[0].entitlements[0].scope=="database"
    assert result.account_enumeration_complete is False
