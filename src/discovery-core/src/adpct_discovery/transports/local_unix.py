"""Bounded fixed-command local collection with host and distro binding."""
import platform
import socket
import subprocess
from .catalog import checked_command, safe_output


def validate_local_target(target):
    if platform.system() != "Linux": raise ValueError("local_runtime_unavailable")
    names = {"localhost", socket.gethostname().lower(), socket.getfqdn().lower()}
    local_ips = {"127.0.0.1", "::1"}
    for name in (socket.gethostname(), socket.getfqdn()):
        try: local_ips.update(address[4][0] for address in socket.getaddrinfo(name, None))
        except OSError: pass
    if target.hostname.lower() not in names and target.hostname not in local_ips: raise ValueError("nonlocal_target")
    if target.ip_address and target.ip_address not in local_ips: raise ValueError("nonlocal_target")
    distro = platform.freedesktop_os_release().get("ID", "")
    accepted = {"rhel": {"rhel"}, "centos": {"centos"}, "ubuntu": {"ubuntu"}, "sles": {"sles", "sled"}}
    if distro not in accepted.get(target.platform.value, set()): raise ValueError("distro_mismatch")


class LocalRunner:
    observed_fingerprint = None

    def __init__(self, **kwargs): self.failures = []
    def __enter__(self): return self
    def __exit__(self, *args): pass

    def run(self, command, timeout=20):
        cmd = checked_command(command)
        try:
            completed = subprocess.run(["/bin/sh", "-c", cmd], capture_output=True, text=True,
                                       timeout=min(max(timeout, 1), 30), env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL":"C"})
            if completed.returncode: self.failures.append(command)
            if len(completed.stdout) > 4_000_000: self.failures.append(command)
            return safe_output(command, completed.stdout[:4_000_000])
        except (OSError, subprocess.TimeoutExpired):
            self.failures.append(command)
            return ""
