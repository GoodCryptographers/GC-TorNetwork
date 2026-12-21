"""End-to-end offline tests for SOCKS5h transport and TorNetworkClient."""

from __future__ import annotations

import json
import socket
import unittest
from unittest.mock import patch

from gc_tor_network.audit_log import AuditLogger
from gc_tor_network.client import TorNetworkClient
from gc_tor_network.config import TorConfig
from gc_tor_network.exceptions import ScopeViolationError, TorProxyUnavailableError
from gc_tor_network.rate_limiter import RateLimitConfig, RateLimiter
from gc_tor_network.scope_guard import ScopeGuard, ScopePolicy

from mocks import MockHttpLabServer, MockSocks5Server


class TestSocks5hAndClient(unittest.TestCase):
    def setUp(self) -> None:
        self.redirect_target = "/echo"
        self.lab = MockHttpLabServer(redirect_location_fn=lambda _p: self.redirect_target)
        self.lab.start()
        self.socks = MockSocks5Server(
            host_map={"lab.authorized.test": (self.lab.host, self.lab.port)}
        )
        self.socks.start()

    def tearDown(self) -> None:
        self.socks.stop()
        self.lab.stop()

    def _make_client(
        self,
        *,
        allowed_domains: tuple[str, ...] = ("lab.authorized.test",),
        audit_logger: AuditLogger | None = None,
    ) -> TorNetworkClient:
        config = TorConfig(socks_host=self.socks.host, socks_port=self.socks.port, timeout_seconds=5.0)
        policy = ScopePolicy(
            allow_external=True,
            allowed_domains=allowed_domains,
            allowed_ports=(self.lab.port, 80, 443),
        )
        limiter = RateLimiter(
            RateLimitConfig(min_interval_seconds=0.0, global_min_interval_seconds=0.0, max_concurrency=2)
        )
        return TorNetworkClient(
            config=config,
            scope_guard=ScopeGuard(policy),
            rate_limiter=limiter,
            audit_logger=audit_logger or AuditLogger(),
        )

    def test_remote_dns_isolation_rotation_and_sanitized_audit(self) -> None:
        audit = AuditLogger()
        client = self._make_client(audit_logger=audit)

        real_getaddrinfo = socket.getaddrinfo

        def guarded_getaddrinfo(host, *args, **kwargs):
            if host not in ("127.0.0.1", "::1", "localhost", None):
                raise AssertionError(f"Local DNS leak detected for host={host!r}")
            return real_getaddrinfo(host, *args, **kwargs)

        url = f"http://lab.authorized.test:{self.lab.port}/echo?secret=super_secret_value"
        with patch.object(socket, "getaddrinfo", side_effect=guarded_getaddrinfo):
            resp1 = client.get(url, headers={"Authorization": "Bearer secret-token"})
            first_iso = client.isolation_id
            new_iso = client.rotate_identity()
            resp2 = client.get(url)

        self.assertEqual(resp1.status_code, 200)
        self.assertEqual(resp2.status_code, 200)
        self.assertNotEqual(first_iso, new_iso)

        # Verify SOCKS5h ATYP=0x03 (domain name) and RFC 1929 stream isolation credentials.
        self.assertEqual(len(self.socks.requests), 2)
        req1, req2 = self.socks.requests
        self.assertEqual(req1.atyp, 0x03)
        self.assertEqual(req1.target_host, "lab.authorized.test")
        self.assertEqual(req1.target_port, self.lab.port)
        self.assertEqual(req1.method, 0x02)
        self.assertEqual(req1.username, first_iso)
        self.assertEqual(req2.username, new_iso)
        self.assertNotEqual(req1.username, req2.username)

        # Verify response body came from the mock lab server.
        payload = json.loads(resp1.body.decode("utf-8"))
        self.assertEqual(payload["method"], "GET")
        self.assertEqual(payload["headers"]["Connection"], "close")

        # Verify audit log omits query value and redacts Authorization.
        self.assertEqual(len(audit.records), 2)
        first_log = json.dumps(audit.records[0])
        self.assertNotIn("super_secret_value", first_log)
        self.assertNotIn("secret-token", first_log)
        self.assertEqual(audit.records[0]["query_keys"], ["secret"])
        self.assertEqual(audit.records[0]["sanitized_headers"]["Authorization"], "[REDACTED]")

    def test_fail_closed_when_proxy_is_down(self) -> None:
        client = self._make_client()
        self.socks.stop()
        before_count = self.lab.request_count

        with self.assertRaises(TorProxyUnavailableError):
            client.get(f"http://lab.authorized.test:{self.lab.port}/echo")

        self.assertEqual(self.lab.request_count, before_count)

    def test_redirect_revalidates_scope(self) -> None:
        self.redirect_target = "https://unauthorized.example.org/steal"
        client = self._make_client()

        with self.assertRaises(ScopeViolationError):
            client.get(
                f"http://lab.authorized.test:{self.lab.port}/redirect",
                follow_redirects=True,
            )


if __name__ == "__main__":
    unittest.main()
