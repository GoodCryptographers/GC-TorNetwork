"""Unit tests for TorController against MockTorControlServer."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gc_tor_network.config import TorConfig
from gc_tor_network.controller import TorController
from gc_tor_network.exceptions import TorControlError, TorCooldownError

from mocks import MockTorControlServer


class TestTorController(unittest.TestCase):
    def test_cookie_auth_getinfo_and_newnym_cooldown(self) -> None:
        cookie_bytes = b"\xde\xad\xbe\xef" * 8
        server = MockTorControlServer(expected_cookie=cookie_bytes, tor_version="0.4.8.99")
        server.start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                cookie_path = Path(tmpdir) / "control_auth_cookie"
                cookie_path.write_bytes(cookie_bytes)

                now = [10.0]
                sleeps: list[float] = []

                def fake_sleep(seconds: float) -> None:
                    sleeps.append(round(seconds, 6))
                    now[0] += seconds

                config = TorConfig(
                    control_host=server.host,
                    control_port=server.port,
                    control_cookie_path=str(cookie_path),
                    newnym_cooldown_seconds=10.0,
                )
                with TorController(config, clock=lambda: now[0], sleeper=fake_sleep) as ctrl:
                    ctrl.authenticate()
                    self.assertEqual(ctrl.get_version(), "0.4.8.99")
                    self.assertTrue(ctrl.is_circuit_established())
                    self.assertIn("line1\n.dotted", ctrl.get_info("multiline/sample"))

                    self.assertTrue(ctrl.signal_newnym())
                    now[0] += 4.0
                    with self.assertRaises(TorCooldownError):
                        ctrl.signal_newnym(wait_for_cooldown=False)

                    self.assertTrue(ctrl.signal_newnym(wait_for_cooldown=True))
                    self.assertEqual(sleeps, [6.0])
        finally:
            server.stop()

    def test_invalid_cookie_rejected(self) -> None:
        server = MockTorControlServer(expected_cookie=b"\x01" * 32)
        server.start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                bad_cookie = Path(tmpdir) / "bad_cookie"
                bad_cookie.write_bytes(b"\x02" * 32)
                config = TorConfig(
                    control_host=server.host,
                    control_port=server.port,
                    control_cookie_path=str(bad_cookie),
                )
                with TorController(config) as ctrl:
                    with self.assertRaises(TorControlError):
                        ctrl.authenticate()
        finally:
            server.stop()

    def test_password_auth(self) -> None:
        password = 's3cr3t"with\\slash'
        server = MockTorControlServer(expected_password=password)
        server.start()
        try:
            config = TorConfig(
                control_host=server.host,
                control_port=server.port,
                control_password=password,
            )
            with TorController(config) as ctrl:
                ctrl.authenticate()
                self.assertEqual(ctrl.get_version(), "0.4.8.12")
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
