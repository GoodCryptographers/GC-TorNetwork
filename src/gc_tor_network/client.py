"""High-level authorized TorNetwork HTTP/HTTPS client."""

from __future__ import annotations

from dataclasses import dataclass
import secrets
import ssl
import threading
import time
from typing import Mapping
from urllib.parse import parse_qsl, urljoin, urlsplit

from .audit_log import AuditLogger
from .config import TorConfig
from .controller import TorController
from .exceptions import ScopeViolationError, TorNetworkError
from .rate_limiter import RateLimiter
from .scope_guard import ScopeGuard
from .socks5h import TorHTTPConnection, TorHTTPSConnection

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_SENSITIVE_REDIRECT_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "api-key",
    }
)


def _extract_query_keys(path_and_query: str) -> list[str]:
    if "?" not in path_and_query:
        return []
    query = path_and_query.split("?", 1)[1]
    return [key for key, _ in parse_qsl(query, keep_blank_values=True)]


def _strip_sensitive_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {
        key: value
        for key, value in headers.items()
        if key.strip().lower() not in _SENSITIVE_REDIRECT_HEADERS
    }


@dataclass(frozen=True)
class TorResponse:
    """HTTP response returned by TorNetworkClient."""

    status_code: int
    reason: str
    headers: dict[str, str]
    body: bytes
    url: str
    latency_ms: float
    isolation_id: str | None


class TorNetworkClient:
    """Authorized, rate-limited, fail-closed HTTP/HTTPS client routed over Tor."""

    def __init__(
        self,
        config: TorConfig | None = None,
        scope_guard: ScopeGuard | None = None,
        rate_limiter: RateLimiter | None = None,
        audit_logger: AuditLogger | None = None,
        controller: TorController | None = None,
        *,
        isolate_streams: bool = True,
        isolation_id: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.config = config if config is not None else TorConfig.for_tor_daemon()
        self.scope_guard = scope_guard if scope_guard is not None else ScopeGuard()
        self.rate_limiter = rate_limiter if rate_limiter is not None else RateLimiter()
        self.audit_logger = audit_logger if audit_logger is not None else AuditLogger()
        self.controller = controller
        self.isolate_streams = isolate_streams
        self._ssl_context = ssl_context
        self._lock = threading.Lock()
        if self.isolate_streams:
            self._isolation_id: str | None = isolation_id or secrets.token_hex(8)
            self._isolation_nonce: str | None = secrets.token_hex(8)
        else:
            self._isolation_id = None
            self._isolation_nonce = None

    @property
    def isolation_id(self) -> str | None:
        with self._lock:
            return self._isolation_id

    def new_stream_isolation(self) -> str:
        """Generate fresh SOCKS5 stream-isolation credentials without sending NEWNYM."""
        with self._lock:
            new_id = secrets.token_hex(8)
            self._isolation_id = new_id
            self._isolation_nonce = secrets.token_hex(8)
            self.isolate_streams = True
            return new_id

    def rotate_identity(self, wait_for_cooldown: bool = False) -> str:
        """Rotate stream isolation credentials and optionally signal ``NEWNYM``."""
        if self.controller is not None:
            self.controller.signal_newnym(wait_for_cooldown=wait_for_cooldown)
        return self.new_stream_isolation()

    def get(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        follow_redirects: bool = False,
        max_redirects: int = 5,
    ) -> TorResponse:
        return self.request(
            "GET",
            url,
            headers=headers,
            follow_redirects=follow_redirects,
            max_redirects=max_redirects,
        )

    def head(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        follow_redirects: bool = False,
        max_redirects: int = 5,
    ) -> TorResponse:
        return self.request(
            "HEAD",
            url,
            headers=headers,
            follow_redirects=follow_redirects,
            max_redirects=max_redirects,
        )

    def post(
        self,
        url: str,
        body: bytes | str | None = None,
        headers: Mapping[str, str] | None = None,
        *,
        follow_redirects: bool = False,
        max_redirects: int = 5,
    ) -> TorResponse:
        return self.request(
            "POST",
            url,
            headers=headers,
            body=body,
            follow_redirects=follow_redirects,
            max_redirects=max_redirects,
        )

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str] | None = None,
        body: bytes | str | None = None,
        *,
        follow_redirects: bool = False,
        max_redirects: int = 5,
    ) -> TorResponse:
        """Send an authorized HTTP/HTTPS request strictly over Tor SOCKS5h."""
        current_method = method.upper()
        current_url = url
        current_headers = dict(headers) if headers else {}
        current_body: bytes | None
        if isinstance(body, str):
            current_body = body.encode("utf-8")
        else:
            current_body = body

        for redirect_count in range(max_redirects + 1):
            response, current_host, current_port = self._execute_single_request(
                current_method,
                current_url,
                current_headers,
                current_body,
            )

            if not follow_redirects or response.status_code not in _REDIRECT_STATUSES:
                return response

            location = None
            for header_name, header_val in response.headers.items():
                if header_name.lower() == "location":
                    location = header_val
                    break
            if not location:
                return response

            if redirect_count >= max_redirects:
                raise TorNetworkError(f"Exceeded max_redirects ({max_redirects})")

            next_url = urljoin(current_url, location)
            next_target = self.scope_guard.validate_url(next_url)

            if next_target.host != current_host or next_target.port != current_port:
                current_headers = _strip_sensitive_headers(current_headers)

            if response.status_code == 303:
                current_method = "GET"
                current_body = None

            current_url = next_url

        raise TorNetworkError(f"Exceeded max_redirects ({max_redirects})")

    def _execute_single_request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
    ) -> tuple[TorResponse, str, int]:
        try:
            target = self.scope_guard.validate_url(url)
        except ScopeViolationError:
            parts = urlsplit(url.strip()) if isinstance(url, str) else urlsplit("")
            self.audit_logger.record_request(
                method=method,
                scheme=parts.scheme.lower() or "unknown",
                host=(parts.hostname or "unknown").lower(),
                port=parts.port or 0,
                path=parts.path or "/",
                status_code=None,
                latency_ms=0.0,
                isolation_id=self.isolation_id,
                outcome="blocked_scope",
                error_type="ScopeViolationError",
                request_headers=headers,
                query_keys=[],
            )
            raise

        query_keys = _extract_query_keys(target.path_and_query)
        req_headers = dict(headers)
        if not any(key.lower() == "connection" for key in req_headers):
            req_headers["Connection"] = "close"

        with self._lock:
            iso_id = self._isolation_id if self.isolate_streams else None
            iso_nonce = self._isolation_nonce if self.isolate_streams else None

        start = time.monotonic()
        conn: TorHTTPConnection | TorHTTPSConnection | None = None

        with self.rate_limiter.acquire(target.host):
            try:
                if target.scheme == "https":
                    conn = TorHTTPSConnection(
                        target.host,
                        port=target.port,
                        timeout=self.config.timeout_seconds,
                        context=self._ssl_context,
                        proxy_host=self.config.socks_host,
                        proxy_port=self.config.socks_port,
                        socks_username=iso_id,
                        socks_password=iso_nonce,
                    )
                else:
                    conn = TorHTTPConnection(
                        target.host,
                        port=target.port,
                        timeout=self.config.timeout_seconds,
                        proxy_host=self.config.socks_host,
                        proxy_port=self.config.socks_port,
                        socks_username=iso_id,
                        socks_password=iso_nonce,
                    )

                conn.request(method, target.path_and_query, body=body, headers=req_headers)
                raw_resp = conn.getresponse()
                resp_body = raw_resp.read()
                resp_headers = {k: v for k, v in raw_resp.getheaders()}
                latency_ms = (time.monotonic() - start) * 1000.0

                self.audit_logger.record_request(
                    method=method,
                    scheme=target.scheme,
                    host=target.host,
                    port=target.port,
                    path=target.sanitized_path,
                    status_code=raw_resp.status,
                    latency_ms=latency_ms,
                    isolation_id=iso_id,
                    outcome="ok",
                    request_headers=req_headers,
                    query_keys=query_keys,
                )

                response = TorResponse(
                    status_code=raw_resp.status,
                    reason=raw_resp.reason,
                    headers=resp_headers,
                    body=resp_body,
                    url=url,
                    latency_ms=latency_ms,
                    isolation_id=iso_id,
                )
                return response, target.host, target.port
            except Exception as exc:
                latency_ms = (time.monotonic() - start) * 1000.0
                self.audit_logger.record_request(
                    method=method,
                    scheme=target.scheme,
                    host=target.host,
                    port=target.port,
                    path=target.sanitized_path,
                    status_code=None,
                    latency_ms=latency_ms,
                    isolation_id=iso_id,
                    outcome="error",
                    error_type=type(exc).__name__,
                    request_headers=req_headers,
                    query_keys=query_keys,
                )
                raise
            finally:
                if conn is not None:
                    conn.close()
