import enum

class Platform(str, enum.Enum):
    # Unix / Linux
    rhel = "rhel"               # Red Hat Enterprise Linux
    centos = "centos"           # CentOS (RHEL-compatible)
    ubuntu = "ubuntu"           # Ubuntu Server
    sles = "sles"               # SUSE Linux Enterprise Server
    solaris = "solaris"         # Oracle Solaris
    aix = "aix"                 # IBM AIX
    hpux = "hpux"               # HP-UX
    # Windows
    windows = "windows"
    # Databases
    mysql = "mysql"             # MySQL / MariaDB
    mssql = "mssql"             # Microsoft SQL Server
    mongodb = "mongodb"         # MongoDB
    oracle_db = "oracle_db"     # Oracle Database
    postgresql = "postgresql"   # PostgreSQL
    redis = "redis"

class AuthSource(str, enum.Enum):
    local = "local"
    ad = "ad"
    ldap = "ldap"
    db_native = "db_native"
    os_integrated = "os_integrated"
    unknown = "unknown"

class PrincipalType(str, enum.Enum):
    human = "human"
    service = "service"
    shared = "shared"
    built_in = "built_in"
    system = "system"
    application = "application"
    unknown = "unknown"

class EnabledStatus(str, enum.Enum):
    enabled = "enabled"
    disabled = "disabled"
    locked = "locked"
    expired = "expired"
    unknown = "unknown"

class InteractiveStatus(str, enum.Enum):
    # Generic values used by non-Windows collectors
    interactive = "interactive"
    non_interactive = "non_interactive"
    unknown = "unknown"
    # Windows-specific values (populated by the interactive classification engine)
    interactive_capable    = "interactive_capable"     # URA / event log confirms interactive
    non_interactive_only   = "non_interactive_only"    # URA explicitly denies interactive
    service_or_batch_only  = "service_or_batch_only"   # gMSA / computer / service run-as
    network_only           = "network_only"            # only network logon types observed
    unknown_review_required = "unknown_review_required"