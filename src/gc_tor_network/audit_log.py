"""Sanitized, thread-safe JSONL audit logging."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import json
from pathlib import Path
import threading
from typing import Any, Mapping, Sequence

REDACTED_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "api-key",
    }
)


def sanitize_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Return a shallow copy of headers with sensitive values redacted."""
    if not headers:
        return {}
    sanitized: dict[str, str] = {}
    for key, value in headers.items():
        if key.strip().lower() in REDACTED_HEADERS:
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = value
    return sanitized


def _format_target(scheme: str, host: str, port: int, path: str) -> str:
    clean_path = path if path.startswith("/") else f"/{path}"
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host}{clean_path}"
    host_display = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{scheme}://{host_display}:{port}{clean_path}"


class AuditLogger:
    """Writes structured JSONL audit records without secrets or query values."""

    def __init__(
        self,
        log_path: str | Path | None = None,
        max_memory_records: int | None = 1000,
    ) -> None:
        self.log_path = Path(log_path) if log_path is not None else None
        self._lock = threading.Lock()
        self._records: deque[dict[str, Any]] = deque(maxlen=max_memory_records)

    @property
    def records(self) -> list[dict[str, Any]]:
        """Return a snapshot of in-memory audit records."""
        with self._lock:
            return list(self._records)

    def record_request(
        self,
        *,
        method: str,
        scheme: str,
        host: str,
        port: int,
        path: str,
        status_code: int | None,
        latency_ms: float,
        isolation_id: str | None,
        outcome: str,
        error_type: str | None = None,
        request_headers: Mapping[str, str] | None = None,
        query_keys: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Record a single outbound request event."""
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        entry: dict[str, Any] = {
            "utc_timestamp": timestamp,
            "method": method.upper(),
            "target": _format_target(scheme, host, port, path),
            "status_code": status_code,
            "latency_ms": round(latency_ms, 3),
            "isolation_id": isolation_id,
            "outcome": outcome,
            "error_type": error_type,
            "sanitized_headers": sanitize_headers(request_headers),
            "query_keys": sorted(set(query_keys)) if query_keys else [],
        }

        line = json.dumps(entry, sort_keys=True) + "\n"
        with self._lock:
            self._records.append(entry)
            if self.log_path is not None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as handle:
                    handle.write(line)
        return entry
