"""JSON conversion with credential material excluded at the output boundary."""
from dataclasses import asdict, is_dataclass
from datetime import date, datetime
from enum import Enum
import re

SENSITIVE = {"password", "secret", "token", "access_token", "private_key", "pkey", "pkey_str", "authentication_string", "credentials", "requirepass", "password_hash", "hash"}


def json_safe(value, secrets=()):
    if is_dataclass(value): value = asdict(value)
    if isinstance(value, Enum): return value.value
    if isinstance(value, (date, datetime)): return value.isoformat()
    if isinstance(value, dict):
        return {str(k): json_safe(v, secrets) for k, v in value.items() if str(k).lower() not in SENSITIVE}
    if isinstance(value, (list, tuple, set)): return [json_safe(v, secrets) for v in value]
    if isinstance(value, str):
        for secret in secrets:
            if secret: value = value.replace(secret, "[redacted]")
        value = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+:[^\s/@]+@", r"\1[redacted]@", value)
        value = re.sub(r"(?<!\S)#[0-9a-fA-F]{64}(?!\S)", "[redacted]", value)
        return value
    if value is None or isinstance(value, (bool, int, float)): return value
    return str(value)


def serialize_result(result, secrets=()):
    """Serialize a CollectionResult for upload.

    ``account_enumeration_complete`` is emitted as a literal boolean: only an
    explicit True from the collector authorizes absence-based lifecycle events.
    """
    safe = json_safe(result, secrets)
    safe["account_enumeration_complete"] = getattr(result, "account_enumeration_complete", False) is True
    return safe
