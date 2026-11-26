"""Probe evidence construction without synthetic timings."""
from datetime import UTC, datetime
from .contracts import ProbeResult

def probe(key, command, output, *, exit_code=0, duration_ms=None, stderr=None, now=None):
    return ProbeResult(key, command, exit_code, stderr, output, duration_ms or 0, now or datetime.now(UTC))
