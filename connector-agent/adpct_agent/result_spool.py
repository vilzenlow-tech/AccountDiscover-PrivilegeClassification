"""Encrypted, bounded local queue for completed results awaiting upload."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from functools import wraps
from pathlib import Path

from cryptography.fernet import Fernet

_queue_lock = threading.RLock()


def _locked(method):
    @wraps(method)
    def synchronized(*args, **kwargs):
        with _queue_lock:
            return method(*args, **kwargs)
    return synchronized


class ResultSpool:
    @_locked
    def __init__(self, cfg):
        self.directory = Path(cfg.result_queue_dir)
        if self.directory.is_symlink():
            raise ValueError("Result queue cannot be a symlink")
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.directory.chmod(0o700)
        key_path = self.directory / ".key"
        try:
            descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            if key_path.is_symlink():
                raise ValueError("Result queue key cannot be a symlink") from None
        else:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(Fernet.generate_key())
        self.cipher = Fernet(key_path.read_bytes())
        self.maximum = cfg.offline_queue_max_mb * 1024 * 1024
        self.chunk_size = cfg.result_chunk_size_mb * 1024 * 1024

    def _path(self, job_id: str) -> Path:
        return self.directory / (hashlib.sha256(job_id.encode()).hexdigest() + ".result")

    @_locked
    def save(self, payload: dict) -> None:
        # Freeze transfer boundaries before persistence, even if console config changes.
        payload.setdefault("_upload_chunk_size", self.chunk_size)
        encoded = self.cipher.encrypt(json.dumps(payload, allow_nan=False).encode())
        path = self._path(payload["job_id"])
        size = sum(p.stat().st_size for p in self.directory.glob("*.result") if p != path)
        if size + len(encoded) > self.maximum:
            raise RuntimeError("Result queue capacity exceeded")
        descriptor, temporary = tempfile.mkstemp(prefix=".upload-", dir=self.directory)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    @_locked
    def pending(self) -> list[dict]:
        result = []
        for path in sorted(self.directory.glob("*.result")):
            if path.is_symlink():
                raise ValueError("Result queue entry cannot be a symlink")
            result.append(json.loads(self.cipher.decrypt(path.read_bytes())))
        return result

    @_locked
    def remove(self, job_id: str) -> None:
        self._path(job_id).unlink(missing_ok=True)
