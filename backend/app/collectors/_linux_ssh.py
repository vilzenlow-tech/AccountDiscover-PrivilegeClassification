"""Shared SSH-based live collection logic for Linux/Unix platforms.

Ubuntu, CentOS, SLES, and any future RHEL-compatible platforms inherit
``LinuxSSHCollector`` and only need to implement ``collect_mock`` plus set
their ``platform`` attribute.  The live path is identical across all of them:
  getent passwd + group, /etc/shadow, /etc/sudoers*, lastlog.
"""
from __future__ import annotations

from app.collectors._mockutil import probe
from app.collectors.base import (
    BaseCollector,
    CollectionResult,
    Credential,
    NormalizedAccount,
    NormalizedEntitlement,
    Target,
)
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    InteractiveStatus,
    PrincipalType,
)


class LinuxSSHCollector(BaseCollector):
    """Base for all SSH-based Linux platform collectors.

    Concrete subclasses must set ``platform`` and implement ``collect_mock``.
    Optionally override ``_classify_principal`` for platform-specific logic.
    """

    # Override in subclasses for accurate source_type labelling.
    _source_type: str = "linux_local"

    def collect_live(self, target: Target, credential: Credential | None) -> CollectionResult:
        from app.collectors._portable import collect_live
        return collect_live(target, credential, source_type=getattr(self, "_source_type", None))

    @staticmethod
    def _classify_principal(name: str, shell: str, uid: int) -> PrincipalType:
        if uid == 0 or name == "root":
            return PrincipalType.built_in
        if uid < 1000 and shell in ("/sbin/nologin", "/usr/sbin/nologin", "/bin/false",
                                     "/usr/bin/false", "/dev/null"):
            return PrincipalType.system
        if shell in ("/sbin/nologin", "/usr/sbin/nologin", "/bin/false",
                     "/usr/bin/false", "/dev/null"):
            return PrincipalType.service
        if name.endswith(("_svc", "_service", "svc", "daemon")):
            return PrincipalType.service
        if name in {"nobody", "nfsnobody", "sync", "shutdown", "halt"}:
            return PrincipalType.system
        return PrincipalType.human
