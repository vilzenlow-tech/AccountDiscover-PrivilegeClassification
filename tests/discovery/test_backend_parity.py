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
    claims={"complete":True}
    plans=[]
    class Collector:
        def collect_live(self,target,credential):
            assert credential.secret=="transient"
            plans.append(target.selected_probe_keys)
            shared=CollectionResult(SharedPlatform(platform),[],[SharedAccount("account","live",principal_type=SharedPrincipal.human,password_last_changed=datetime(2020,1,1,tzinfo=UTC),native_id="7",entitlements=[NormalizedEntitlement("role","reader",scope="database")])])
            # The shared engine's completeness claim is carried, never invented.
            shared.account_enumeration_complete=claims["complete"]
            return shared
    monkeypatch.setattr(runtime,"collector_for",lambda value:Collector())
    wrapper=getattr(import_module("app.collectors."+module),cls)()
    result=wrapper.collect_live(Target("a","host",None,None,None,Platform(platform)),Credential("audit","password","transient"))
    assert isinstance(result.accounts[0],NormalizedAccount)
    assert result.accounts[0].principal_type is PrincipalType.human
    assert result.accounts[0].password_last_changed.year==2020
    assert result.accounts[0].entitlements[0].scope=="database"
    assert result.accounts[0].native_id=="7"
    assert result.account_enumeration_complete is True
    claims["complete"]="true"  # anything but a literal True is incomplete
    narrowed=Target("a","host",None,None,None,Platform(platform),selected_probe_keys=frozenset(wrapper.account_enumeration_probes))
    result=wrapper.collect_live(narrowed,Credential("audit","password","transient"))
    assert result.account_enumeration_complete is False
    assert plans==[None,frozenset(wrapper.account_enumeration_probes)]
