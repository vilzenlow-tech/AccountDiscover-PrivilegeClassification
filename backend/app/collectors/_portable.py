"""Adapt portable live discovery to the existing central collector types."""
from dataclasses import fields, is_dataclass
from enum import Enum
from app.collectors import base
from app.models import enums


def collect_live(target, credential, *, source_type=None):
    from adpct_discovery import runtime
    from adpct_discovery.contracts import Target, Credential
    from adpct_discovery.enums import Platform
    from adpct_discovery.serialization import SENSITIVE, json_safe
    from adpct_discovery.transports.ssh import SSHRunner

    class CentralSSHRunner(SSHRunner):
        def __init__(self, **kwargs):
            # Central scans retain the existing first-use enrollment behavior.
            # Agent-mediated SSH requires a pin at its public runtime boundary.
            super().__init__(**kwargs, allow_tofu=True)

    collector = runtime.collector_for(target.platform.value)
    collector.runner_class = CentralSSHRunner
    if source_type: collector._source_type = source_type
    # The validated probe plan travels with the target: the shared collectors
    # run only those probes, so a narrowed plan never runs non-account commands.
    selected = getattr(target, "selected_probe_keys", None)
    spec = Target(target.asset_id, target.hostname, target.ip_address, target.instance,
                  target.port, Platform(target.platform.value), dict(target.options),
                  selected_probe_keys=frozenset(selected) if selected is not None else None)
    transient = Credential(credential.username, credential.auth_method, credential.secret, dict(credential.extra)) if credential else None
    collected = collector.collect_live(spec, transient)
    secrets = (credential.secret,) if credential else ()

    def convert(value):
        if isinstance(value, Enum):
            return getattr(enums, type(value).__name__)(value.value)
        if is_dataclass(value):
            return getattr(base, type(value).__name__)(**{f.name: convert(getattr(value, f.name)) for f in fields(value)})
        if isinstance(value, list): return [convert(item) for item in value]
        if isinstance(value, dict): return {key: convert(item) for key, item in value.items() if str(key).lower() not in SENSITIVE}
        if isinstance(value, str): return json_safe(value, secrets)
        return value

    result = convert(collected)
    # The shared collector sets the flag only when every account probe exited 0
    # and parsed fully; only a literal True is carried. BaseCollector.collect
    # can still lower it (declared probes missing or failed), never raise it.
    result.account_enumeration_complete = getattr(collected, "account_enumeration_complete", False) is True
    basic_linux = target.platform.value in runtime.LINUX and target.options.get("scan_type") == "basic_discovery"
    required = {"getent_passwd", "getent_group"} if basic_linux else runtime.REQUIRED[target.platform.value]
    narrowed = spec.selected_probe_keys is not None
    if narrowed:
        # Probes left out of the plan are not failures, only unplanned.
        required = required & spec.selected_probe_keys
    good = {probe.probe_key for probe in result.probes if probe.exit_code == 0}
    missing = required - good
    if missing:
        result.warnings.append("Required probes unavailable: " + ", ".join(sorted(missing)))
    # A narrowed plan skipped entitlement probes, so its grants are never a
    # complete set and must not replace earlier observations.
    result.entitlements_complete = not (
        narrowed or basic_linux or missing or result.warnings or any(probe.exit_code != 0 for probe in result.probes)
    )
    return result
