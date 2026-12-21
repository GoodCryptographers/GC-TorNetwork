"""GC-TorNetwork: defensive, authorization-first Tor routing library."""

from __future__ import annotations

from .audit_log import AuditLogger, REDACTED_HEADERS, sanitize_headers
from .client import TorNetworkClient, TorResponse
from .config import TorConfig
from .controller import TorController
from .exceptions import (
    ScopeViolationError,
    TorControlError,
    TorCooldownError,
    TorNetworkError,
    TorProxyUnavailableError,
    TorSocksError,
)
from .health import HealthReport, TorHealthChecker
from .rate_limiter import RateLimitConfig, RateLimiter
from .resilience import (
    ProbeSample,
    ResilienceAuditReport,
    ResilienceAuditor,
    SecurityHeaderCheck,
    inspect_security_headers,
)
from .scope_guard import ParsedTarget, ScopeGuard, ScopePolicy

__all__ = [
    "AuditLogger",
    "HealthReport",
    "ParsedTarget",
    "ProbeSample",
    "REDACTED_HEADERS",
    "RateLimitConfig",
    "RateLimiter",
    "ResilienceAuditReport",
    "ResilienceAuditor",
    "ScopeGuard",
    "ScopePolicy",
    "ScopeViolationError",
    "SecurityHeaderCheck",
    "TorConfig",
    "TorControlError",
    "TorController",
    "TorCooldownError",
    "TorHealthChecker",
    "TorNetworkClient",
    "TorNetworkError",
    "TorProxyUnavailableError",
    "TorResponse",
    "TorSocksError",
    "inspect_security_headers",
    "sanitize_headers",
]

__version__ = "0.1.0"
