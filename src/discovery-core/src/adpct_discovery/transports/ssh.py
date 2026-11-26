"""SSH with pinned host-key verification before credentials are sent."""
import base64
import hashlib
import hmac
import io
from .catalog import OUTPUT_LIMIT, TIMEOUT_EXIT, TRANSPORT_EXIT, CommandResult, checked_command, safe_output


class SSHHostKeyMismatch(RuntimeError): pass


class SSHRunner:
    def __init__(self, hostname, port, username, password=None, pkey_str=None, timeout=20, expected_fingerprint=None, allow_tofu=False):
        import paramiko
        if not expected_fingerprint and not allow_tofu: raise SSHHostKeyMismatch("A pinned host key is required")
        self.failures=[]
        self.observed_fingerprint=None
        self._client=paramiko.SSHClient()
        runner=self
        class PinnedPolicy(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, host, key):
                fingerprint=base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
                if expected_fingerprint and not hmac.compare_digest(fingerprint, expected_fingerprint.removeprefix("SHA256:")):
                    raise SSHHostKeyMismatch("SSH host key does not match the assigned asset")
                runner.observed_fingerprint=fingerprint
        self._client.set_missing_host_key_policy(PinnedPolicy())
        bounded=min(max(timeout,1),30)
        kwargs=dict(hostname=hostname, port=port, username=username, timeout=bounded,
                    auth_timeout=bounded, banner_timeout=bounded, look_for_keys=False, allow_agent=False)
        if pkey_str:
            key=None
            for kind in (paramiko.Ed25519Key,paramiko.ECDSAKey,paramiko.RSAKey):
                try:
                    key=kind.from_private_key(io.StringIO(pkey_str)); break
                except (ValueError,paramiko.SSHException): pass
            if key is None: raise ValueError("Unsupported SSH private key")
            kwargs["pkey"]=key
        else: kwargs["password"]=password
        try: self._client.connect(**kwargs)
        except Exception:
            self._client.close()
            raise

    def run_result(self, command, timeout=20):
        cmd=checked_command(command)
        try:
            _,stdout,stderr=self._client.exec_command("LC_ALL=C; export LC_ALL; " + cmd, timeout=min(max(timeout,1),30))
            # The limit is in bytes. Compare before decoding: multibyte text has
            # fewer characters than bytes, so a character count hides a cut.
            raw=stdout.read(OUTPUT_LIMIT+1)
            # Errors may contain secrets or file content, so never serialize them.
            stderr.read(8192)
            code=stdout.channel.recv_exit_status()
        except TimeoutError:
            self.failures.append(command)
            return CommandResult("", TIMEOUT_EXIT)
        except OSError:
            self.failures.append(command)
            return CommandResult("", TRANSPORT_EXIT)
        if len(raw)>OUTPUT_LIMIT and code==0:
            code=1  # truncated output is not a complete read
        if code: self.failures.append(command)
        out=raw[:OUTPUT_LIMIT].decode("utf-8",errors="replace")
        return CommandResult(safe_output(command,out), code)

    def run(self, command, timeout=20):
        return self.run_result(command, timeout).stdout

    def __enter__(self): return self
    def __exit__(self,*args): self._client.close()
