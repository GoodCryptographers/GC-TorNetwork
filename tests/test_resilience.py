"""Tests for ResilienceAuditor, header inspection, and the audit CLI subcommand."""

from __future__ import annotations

from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest

from gc_tor_network.audit_log import AuditLogger
from gc_tor_network.cli import main as cli_main
from gc_tor_network.config import TorConfig
from gc_tor_network.client import TorNetworkClient
from gc_tor_network.exceptions import ScopeViolationError
from gc_tor_network.rate_limiter import RateLimitConfig, RateLimiter
from gc_tor_network.resilience import ResilienceAuditor, inspect_security_headers
from gc_tor_network.scope_guard import ScopeGuard, ScopePolicy

from mocks import MockSocks5Server


class _CustomHeaderLabServer:
    def __init__(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                if self.path == "/blocked":
                    body = b"forbidden"
                    self.send_response(403)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Server", "CustomLab/1.2.3")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class TestResilienceAuditor(unittest.TestCase):
    def setUp(self) -> None:
        self.lab = _CustomHeaderLabServer()
        self.lab.start()
        self.socks = MockSocks5Server(
            host_map={"lab.authorized.test": (self.lab.host, self.lab.port)}
        )
        self.socks.start()

    def tearDown(self) -> None:
        self.socks.stop()
        self.lab.stop()

    def _make_client(self) -> TorNetworkClient:
        config = TorConfig(socks_host=self.socks.host, socks_port=self.socks.port, timeout_seconds=5.0)
        policy = ScopePolicy(
            allow_external=True,
            allowed_domains=("lab.authorized.test",),
            allowed_ports=(self.lab.port,),
        )
        limiter = RateLimiter(
            RateLimitConfig(min_interval_seconds=0.0, global_min_interval_seconds=0.0)
        )
        return TorNetworkClient(
            config=config,
            scope_guard=ScopeGuard(policy),
            rate_limiter=limiter,
            audit_logger=AuditLogger(),
        )

    def test_inspect_security_headers_https_vs_http(self) -> None:
        headers = {
            "x-content-type-options": "nosniff",
            "Server": "nginx/1.25",
            "X-Powered-By": "PHP/8.2",
        }
        http_check = inspect_security_headers(headers, is_https=False)
        self.assertIn("x-content-type-options", http_check.present)
        self.assertNotIn("strict-transport-security", http_check.missing)
        self.assertIn("content-security-policy", http_check.missing)
        self.assertEqual(len(http_check.warnings), 2)

        https_check = inspect_security_headers(headers, is_https=True)
        self.assertIn("strict-transport-security", https_check.missing)

    def test_audit_collects_samples_headers_and_stream_isolation(self) -> None:
        auditor = ResilienceAuditor(self._make_client())
        report = auditor.audit_url(
            f"http://lab.authorized.test:{self.lab.port}/health",
            samples=2,
            rotate_stream_between_samples=True,
        )

        self.assertEqual(report.success_count, 2)
        self.assertEqual(report.blocked_count, 0)
        self.assertEqual(report.error_count, 0)
        self.assertIsNotNone(report.avg_latency_ms)
        self.assertEqual(len(self.socks.requests), 2)
        self.assertNotEqual(self.socks.requests[0].username, self.socks.requests[1].username)

        self.assertIsNotNone(report.header_audit)
        assert report.header_audit is not None
        self.assertIn("x-content-type-options", report.header_audit.present)
        self.assertIn("x-frame-options", report.header_audit.present)
        self.assertIn("content-security-policy", report.header_audit.missing)
        self.assertTrue(any("server" in w.lower() for w in report.header_audit.warnings))

        md = report.to_markdown()
        self.assertIn("# Tor Resilience Audit Report", md)
        self.assertIn("## Probe Samples", md)
        self.assertIn("## Security Header Audit", md)
        self.assertIn("DISCLOSURE_TEMPLATE.md", md)

    def test_audit_detects_blocked_status(self) -> None:
        auditor = ResilienceAuditor(self._make_client())
        report = auditor.audit_url(f"http://lab.authorized.test:{self.lab.port}/blocked", samples=1)
        self.assertEqual(report.success_count, 0)
        self.assertEqual(report.blocked_count, 1)
        self.assertEqual(report.error_count, 0)
        self.assertTrue(report.samples[0].blocked_or_challenged)
        self.assertEqual(report.samples[0].status_code, 403)

    def test_audit_enforces_scope_and_sample_bounds(self) -> None:
        auditor = ResilienceAuditor(self._make_client())
        with self.assertRaises(ScopeViolationError):
            auditor.audit_url("https://unlisted.example.org/", samples=1)
        with self.assertRaises(ValueError):
            auditor.audit_url(f"http://lab.authorized.test:{self.lab.port}/health", samples=0)
        with self.assertRaises(ValueError):
            auditor.audit_url(f"http://lab.authorized.test:{self.lab.port}/health", samples=6)

    def test_cli_audit_json_markdown_and_scope_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            allowlist = Path(tmpdir) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    {
                        "allow_external": True,
                        "allowed_domains": ["lab.authorized.test"],
                        "allowed_domain_suffixes": [],
                        "allowed_cidrs": ["127.0.0.0/8"],
                        "allowed_ports": [self.lab.port],
                    }
                ),
                encoding="utf-8",
            )

            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                code_json = cli_main(
                    [
                        "audit",
                        "--allowlist",
                        str(allowlist),
                        "--url",
                        f"http://lab.authorized.test:{self.lab.port}/health",
                        "--socks-port",
                        str(self.socks.port),
                        "--samples",
                        "2",
                        "--isolate-each",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code_json, 0)
            parsed = json.loads(buf_json.getvalue())
            self.assertEqual(parsed["success_count"], 2)

            md_path = Path(tmpdir) / "report.md"
            code_md = cli_main(
                [
                    "audit",
                    "--allowlist",
                    str(allowlist),
                    "--url",
                    f"http://lab.authorized.test:{self.lab.port}/health",
                    "--socks-port",
                    str(self.socks.port),
                    "--format",
                    "markdown",
                    "--output",
                    str(md_path),
                ]
            )
            self.assertEqual(code_md, 0)
            self.assertIn("# Tor Resilience Audit Report", md_path.read_text(encoding="utf-8"))

            buf_denied = io.StringIO()
            with redirect_stdout(buf_denied):
                code_denied = cli_main(
                    [
                        "audit",
                        "--allowlist",
                        str(allowlist),
                        "--url",
                        "https://unlisted.example.org/",
                    ]
                )
            self.assertEqual(code_denied, 2)
            self.assertFalse(json.loads(buf_denied.getvalue())["allowed"])


if __name__ == "__main__":
    unittest.main()
