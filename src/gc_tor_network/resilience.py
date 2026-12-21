"""Defensive privacy and Tor resilience auditing utilities."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from .client import TorNetworkClient
from .exceptions import TorNetworkError

RECOMMENDED_SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)

FINGERPRINT_INFO_HEADERS = (
    "server",
    "x-powered-by",
)

BLOCK_OR_CHALLENGE_STATUSES = frozenset({403, 429, 503})


@dataclass(frozen=True)
class SecurityHeaderCheck:
    """Result of inspecting HTTP response headers for baseline hardening."""

    present: dict[str, str]
    missing: tuple[str, ...]
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "present": dict(self.present),
            "missing": list(self.missing),
            "warnings": list(self.warnings),
        }


def inspect_security_headers(
    headers: Mapping[str, str],
    *,
    is_https: bool,
) -> SecurityHeaderCheck:
    """Inspect response headers case-insensitively for defensive baselines."""
    normalized: dict[str, str] = {k.strip().lower(): v for k, v in headers.items()}

    present: dict[str, str] = {}
    missing: list[str] = []
    for name in RECOMMENDED_SECURITY_HEADERS:
        if name == "strict-transport-security" and not is_https:
            if name in normalized:
                present[name] = normalized[name]
            continue
        if name in normalized:
            present[name] = normalized[name]
        else:
            missing.append(name)

    warnings: list[str] = []
    for info_name in FINGERPRINT_INFO_HEADERS:
        if info_name in normalized and normalized[info_name].strip():
            warnings.append(
                f"Response exposes {info_name} header ({normalized[info_name].strip()})"
            )

    return SecurityHeaderCheck(
        present=present,
        missing=tuple(missing),
        warnings=tuple(warnings),
    )


@dataclass(frozen=True)
class ProbeSample:
    """Single authorized probe outcome collected during a resilience audit."""

    sample_index: int
    isolation_id: str | None
    status_code: int | None
    latency_ms: float
    blocked_or_challenged: bool
    error: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_index": self.sample_index,
            "isolation_id": self.isolation_id,
            "status_code": self.status_code,
            "latency_ms": round(self.latency_ms, 3),
            "blocked_or_challenged": self.blocked_or_challenged,
            "error": self.error,
        }


@dataclass(frozen=True)
class ResilienceAuditReport:
    """Aggregated report from a Tor resilience and privacy header audit."""

    target_url: str
    utc_timestamp: str
    samples: tuple[ProbeSample, ...]
    success_count: int
    blocked_count: int
    error_count: int
    min_latency_ms: float | None
    avg_latency_ms: float | None
    max_latency_ms: float | None
    header_audit: SecurityHeaderCheck | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_url": self.target_url,
            "utc_timestamp": self.utc_timestamp,
            "samples": [s.to_dict() for s in self.samples],
            "success_count": self.success_count,
            "blocked_count": self.blocked_count,
            "error_count": self.error_count,
            "min_latency_ms": None if self.min_latency_ms is None else round(self.min_latency_ms, 3),
            "avg_latency_ms": None if self.avg_latency_ms is None else round(self.avg_latency_ms, 3),
            "max_latency_ms": None if self.max_latency_ms is None else round(self.max_latency_ms, 3),
            "header_audit": None if self.header_audit is None else self.header_audit.to_dict(),
        }

    def to_markdown(self) -> str:
        """Render a concise Markdown summary suitable for defensive review."""
        lines = [
            "# Tor Resilience Audit Report",
            "",
            f"- **Target:** `{self.target_url}`",
            f"- **Timestamp (UTC):** `{self.utc_timestamp}`",
            "",
            "## Summary",
            "",
            f"- **Samples:** {len(self.samples)}",
            f"- **Success:** {self.success_count}",
            f"- **Blocked/Challenged:** {self.blocked_count}",
            f"- **Errors:** {self.error_count}",
        ]
        if self.avg_latency_ms is not None:
            lines.append(
                f"- **Latency (ms):** min `{self.min_latency_ms:.3f}` / "
                f"avg `{self.avg_latency_ms:.3f}` / max `{self.max_latency_ms:.3f}`"
            )
        else:
            lines.append("- **Latency (ms):** N/A")

        lines.extend(
            [
                "",
                "## Probe Samples",
                "",
                "| # | Isolation ID | Status | Latency (ms) | Blocked/Challenged | Error |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for sample in self.samples:
            iso = sample.isolation_id or "-"
            status = str(sample.status_code) if sample.status_code is not None else "-"
            blocked = "yes" if sample.blocked_or_challenged else "no"
            err = sample.error.replace("|", "\\|") if sample.error else "-"
            lines.append(
                f"| {sample.sample_index} | `{iso}` | {status} | "
                f"{sample.latency_ms:.3f} | {blocked} | {err} |"
            )

        lines.extend(["", "## Security Header Audit", ""])
        if self.header_audit is None:
            lines.append("No successful response was received to inspect headers.")
        else:
            if self.header_audit.present:
                lines.append("**Present headers:**")
                for name in sorted(self.header_audit.present):
                    lines.append(f"- `{name}`: `{self.header_audit.present[name]}`")
            else:
                lines.append("**Present headers:** None")

            lines.append("")
            if self.header_audit.missing:
                lines.append("**Missing recommended headers:**")
                for name in self.header_audit.missing:
                    lines.append(f"- `{name}`")
            else:
                lines.append("**Missing recommended headers:** None")

            if self.header_audit.warnings:
                lines.append("")
                lines.append("**Informational warnings:**")
                for warning in self.header_audit.warnings:
                    lines.append(f"- {warning}")

        lines.extend(
            [
                "",
                "## Authorized Testing & Disclosure Note",
                "",
                "Run audits strictly against owned labs or explicitly authorized targets. "
                "If a finding warrants reporting, follow `docs/DISCLOSURE_TEMPLATE.md` and "
                "check the target's `/.well-known/security.txt` or program policy.",
            ]
        )
        return "\n".join(lines) + "\n"


class ResilienceAuditor:
    """Performs low-noise, scope-enforced Tor resilience and header checks."""

    MAX_SAMPLES = 5

    def __init__(self, client: TorNetworkClient) -> None:
        self.client = client

    def audit_url(
        self,
        url: str,
        *,
        samples: int = 1,
        rotate_stream_between_samples: bool = False,
    ) -> ResilienceAuditReport:
        """Probe an authorized URL over Tor and collect baseline metrics."""
        if isinstance(samples, bool) or not isinstance(samples, int) or not (1 <= samples <= self.MAX_SAMPLES):
            raise ValueError(f"samples must be an integer between 1 and {self.MAX_SAMPLES}, got {samples!r}")

        parsed = self.client.scope_guard.validate_url(url)
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        probe_samples: list[ProbeSample] = []
        latencies: list[float] = []
        success_count = 0
        blocked_count = 0
        error_count = 0
        header_audit: SecurityHeaderCheck | None = None

        for idx in range(1, samples + 1):
            if rotate_stream_between_samples and idx > 1:
                self.client.new_stream_isolation()

            current_iso = self.client.isolation_id
            try:
                resp = self.client.get(url)
                blocked_or_challenged = (
                    resp.status_code in BLOCK_OR_CHALLENGE_STATUSES
                    or any(k.lower() == "cf-mitigated" for k in resp.headers)
                )
                latencies.append(resp.latency_ms)
                if blocked_or_challenged:
                    blocked_count += 1
                else:
                    success_count += 1
                    if header_audit is None:
                        header_audit = inspect_security_headers(
                            resp.headers,
                            is_https=(parsed.scheme == "https"),
                        )

                probe_samples.append(
                    ProbeSample(
                        sample_index=idx,
                        isolation_id=resp.isolation_id,
                        status_code=resp.status_code,
                        latency_ms=resp.latency_ms,
                        blocked_or_challenged=blocked_or_challenged,
                        error=None,
                    )
                )
            except TorNetworkError as exc:
                error_count += 1
                probe_samples.append(
                    ProbeSample(
                        sample_index=idx,
                        isolation_id=current_iso,
                        status_code=None,
                        latency_ms=0.0,
                        blocked_or_challenged=False,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )

        if latencies:
            min_lat: float | None = min(latencies)
            avg_lat: float | None = sum(latencies) / len(latencies)
            max_lat: float | None = max(latencies)
        else:
            min_lat = avg_lat = max_lat = None

        return ResilienceAuditReport(
            target_url=url,
            utc_timestamp=timestamp,
            samples=tuple(probe_samples),
            success_count=success_count,
            blocked_count=blocked_count,
            error_count=error_count,
            min_latency_ms=min_lat,
            avg_latency_ms=avg_lat,
            max_latency_ms=max_lat,
            header_audit=header_audit,
        )
