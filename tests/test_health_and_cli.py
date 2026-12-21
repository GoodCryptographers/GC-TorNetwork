"""Tests for TorHealthChecker and the gc-tor-check CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout

from gc_tor_network.cli import main as cli_main
from gc_tor_network.config import TorConfig
from gc_tor_network.health import TorHealthChecker

from mocks import MockSocks5Server, MockTorControlServer


class TestHealthAndCli(unittest.TestCase):
    def test_health_checker_healthy_and_down(self) -> None:
        socks = MockSocks5Server()
        control = MockTorControlServer(expected_password="pw", tor_version="0.4.8.12")
        socks.start()
        control.start()
        try:
            config = TorConfig(
                socks_host=socks.host,
                socks_port=socks.port,
                control_host=control.host,
                control_port=control.port,
                control_password="pw",
            )
            report = TorHealthChecker(config).run()
            self.assertTrue(report.socks_reachable)
            self.assertTrue(report.control_reachable)
            self.assertEqual(report.tor_version, "0.4.8.12")
            self.assertTrue(report.circuit_established)
            self.assertEqual(report.errors, ())
        finally:
            socks.stop()
            control.stop()

        down_report = TorHealthChecker(config).run()
        self.assertFalse(down_report.socks_reachable)
        self.assertFalse(down_report.control_reachable)
        self.assertEqual(len(down_report.errors), 2)

    def test_cli_validate_scope_and_health(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            allowlist = Path(tmpdir) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    {
                        "allow_external": False,
                        "allowed_domains": ["localhost"],
                        "allowed_domain_suffixes": [],
                        "allowed_cidrs": ["127.0.0.0/8", "::1/128"],
                        "allowed_ports": [80, 443, 8000],
                    }
                ),
                encoding="utf-8",
            )

            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                code_ok = cli_main(
                    [
                        "validate-scope",
                        "--allowlist",
                        str(allowlist),
                        "--url",
                        "http://localhost:8000/health",
                    ]
                )
            self.assertEqual(code_ok, 0)
            self.assertTrue(json.loads(buf_ok.getvalue())["allowed"])

            buf_denied = io.StringIO()
            with redirect_stdout(buf_denied):
                code_denied = cli_main(
                    [
                        "validate-scope",
                        "--allowlist",
                        str(allowlist),
                        "--url",
                        "https://unlisted.example.org/",
                    ]
                )
            self.assertEqual(code_denied, 2)
            self.assertFalse(json.loads(buf_denied.getvalue())["allowed"])

        socks = MockSocks5Server()
        control = MockTorControlServer(tor_version="0.4.8.12")
        socks.start()
        control.start()
        try:
            buf_health = io.StringIO()
            with redirect_stdout(buf_health):
                code_health = cli_main(
                    [
                        "health",
                        "--socks-port",
                        str(socks.port),
                        "--control-port",
                        str(control.port),
                    ]
                )
            self.assertEqual(code_health, 0)
            parsed = json.loads(buf_health.getvalue())
            self.assertTrue(parsed["socks_reachable"])
            self.assertTrue(parsed["control_reachable"])
        finally:
            socks.stop()
            control.stop()


if __name__ == "__main__":
    unittest.main()
