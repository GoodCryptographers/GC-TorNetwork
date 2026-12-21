"""Unit tests for ScopeGuard and ScopePolicy."""

from __future__ import annotations

import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from gc_tor_network.exceptions import ScopeViolationError
from gc_tor_network.scope_guard import ScopeGuard, ScopePolicy


class TestScopeGuard(unittest.TestCase):
    def test_default_allows_loopback_only(self) -> None:
        guard = ScopeGuard(ScopePolicy(allowed_ports=(80, 443, 8000)))
        for url, expected_host, expected_port in [
            ("http://localhost:8000/health", "localhost", 8000),
            ("http://127.0.0.1/status", "127.0.0.1", 80),
            ("https://[::1]/api", "::1", 443),
        ]:
            target = guard.validate_url(url)
            self.assertEqual(target.host, expected_host)
            self.assertEqual(target.port, expected_port)

    def test_default_denies_external_domains_and_ips(self) -> None:
        guard = ScopeGuard()
        for url in [
            "https://example.com/",
            "http://93.184.216.34/",
            "https://check.torproject.org/api/ip",
        ]:
            with self.assertRaises(ScopeViolationError):
                guard.validate_url(url)

    def test_external_domains_suffixes_and_cidrs(self) -> None:
        policy = ScopePolicy(
            allow_external=True,
            allowed_domains=("lab.authorized.test",),
            allowed_domain_suffixes=(".example.org",),
            allowed_cidrs=("127.0.0.0/8", "10.20.0.0/16"),
            allowed_ports=(80, 443, 8443),
        )
        guard = ScopeGuard(policy)

        self.assertEqual(guard.validate_url("https://lab.authorized.test./a").host, "lab.authorized.test")
        self.assertEqual(guard.validate_url("https://sub.example.org:8443/x").port, 8443)
        self.assertEqual(guard.validate_url("https://example.org/").host, "example.org")
        self.assertEqual(guard.validate_url("http://10.20.1.5/").host, "10.20.1.5")

        # Evil lookalike suffix and unlisted CIDR/port must fail.
        for bad_url in [
            "https://evil-example.org/",
            "http://10.21.0.1/",
            "https://lab.authorized.test:9999/",
            "https://unlisted.other.org/",
        ]:
            with self.assertRaises(ScopeViolationError):
                guard.validate_url(bad_url)

    def test_rejects_bad_schemes_and_embedded_credentials(self) -> None:
        guard = ScopeGuard()
        for bad_url in [
            "file:///etc/passwd",
            "ftp://localhost/file",
            "http://user:pass@localhost/secret",
            "http://user@localhost/secret",
            "",
        ]:
            with self.assertRaises(ScopeViolationError):
                guard.validate_url(bad_url)

    def test_zero_local_dns_during_validation(self) -> None:
        policy = ScopePolicy(
            allow_external=True,
            allowed_domains=("nonexistent.authorized.test",),
            allowed_ports=(443,),
        )
        guard = ScopeGuard(policy)
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS leak!")):
            target = guard.validate_url("https://nonexistent.authorized.test/check?a=1")
        self.assertEqual(target.host, "nonexistent.authorized.test")
        self.assertEqual(target.sanitized_path, "/check")
        self.assertEqual(target.path_and_query, "/check?a=1")

    def test_from_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = Path(tmpdir) / "allowlist.json"
            policy_path.write_text(
                json.dumps(
                    {
                        "allow_external": True,
                        "allowed_domains": ["app.authorized.test"],
                        "allowed_domain_suffixes": ["staging.test"],
                        "allowed_cidrs": ["127.0.0.0/8"],
                        "allowed_ports": [80, 443],
                    }
                ),
                encoding="utf-8",
            )
            policy = ScopePolicy.from_json_file(policy_path)
            self.assertTrue(policy.allow_external)
            guard = ScopeGuard(policy)
            self.assertEqual(guard.validate_url("https://api.staging.test/v1").host, "api.staging.test")


if __name__ == "__main__":
    unittest.main()
