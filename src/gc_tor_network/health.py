"""Health and reachability diagnostics for local Tor services."""

from __future__ import annotations

from dataclasses import dataclass
import json
import socket
from typing import Any

from .client import TorNetworkClient
from .config import TorConfig
from .controller import TorController
from .exceptions import TorControlError, TorNetworkError

DEFAULT_EXIT_CHECK_URL = "https://check.torproject.org/api/ip"


@dataclass(frozen=True)
class HealthReport:
    """Snapshot of local Tor SOCKS5, ControlPort, and optional exit verification."""

    socks_reachable: bool
    control_reachable: bool
    tor_version: str | None
    circuit_established: bool | None
    exit_check: dict[str, Any] | None
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "socks_reachable": self.socks_reachable,
            "control_reachable": self.control_reachable,
            "tor_version": self.tor_version,
            "circuit_established": self.circuit_established,
            "exit_check": self.exit_check,
            "errors": list(self.errors),
        }


class TorHealthChecker:
    """Checks local Tor SOCKS5 reachability, ControlPort status, and exit routing."""

    def __init__(self, config: TorConfig | None = None) -> None:
        self.config = config if config is not None else TorConfig.for_tor_daemon()

    def check_socks(self) -> bool:
        """Verify local SOCKS5 proxy accepts TCP connections and a no-auth greeting."""
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection(
                (self.config.socks_host, self.config.socks_port),
                timeout=min(self.config.timeout_seconds, 5.0),
            )
            sock.settimeout(min(self.config.timeout_seconds, 5.0))
            sock.sendall(b"\x05\x01\x00")
            reply = b""
            while len(reply) < 2:
                chunk = sock.recv(2 - len(reply))
                if not chunk:
                    return False
                reply += chunk
            return reply[0] == 0x05 and reply[1] in (0x00, 0x02)
        except OSError:
            return False
        finally:
            if sock is not None:
                sock.close()

    def check_control(self) -> tuple[bool, str | None, bool | None]:
        """Connect, authenticate, and query version + circuit status on ControlPort."""
        controller = TorController(self.config)
        try:
            controller.connect()
            controller.authenticate()
            version = controller.get_version()
            established = controller.is_circuit_established()
            return True, version, established
        except TorControlError:
            return False, None, None
        finally:
            controller.close()

    def check_exit_ip(
        self,
        client: TorNetworkClient,
        check_url: str = DEFAULT_EXIT_CHECK_URL,
    ) -> dict[str, Any]:
        """Verify exit IP strictly through ``client`` (respecting its ScopeGuard)."""
        client.scope_guard.validate_url(check_url)
        response = client.get(check_url)
        try:
            payload = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = {"raw_body": response.body.decode("utf-8", errors="replace")}
        return {
            "status_code": response.status_code,
            "latency_ms": round(response.latency_ms, 3),
            "data": payload,
        }

    def run(
        self,
        client: TorNetworkClient | None = None,
        verify_exit: bool = False,
        check_url: str = DEFAULT_EXIT_CHECK_URL,
    ) -> HealthReport:
        """Execute configured health checks and return a HealthReport."""
        errors: list[str] = []

        socks_ok = self.check_socks()
        if not socks_ok:
            errors.append(
                f"SOCKS5 proxy unreachable at {self.config.socks_host}:{self.config.socks_port}"
            )

        control_ok, tor_version, circuit_ok = self.check_control()
        if not control_ok:
            target = (
                self.config.control_socket_path
                if self.config.control_socket_path is not None
                else f"{self.config.control_host}:{self.config.control_port}"
            )
            errors.append(f"ControlPort unreachable or auth failed at {target}")

        exit_result: dict[str, Any] | None = None
        if verify_exit:
            if client is None:
                errors.append("verify_exit=True requires a TorNetworkClient instance")
            else:
                try:
                    exit_result = self.check_exit_ip(client, check_url=check_url)
                except TorNetworkError as exc:
                    errors.append(f"Exit check failed: {exc}")

        return HealthReport(
            socks_reachable=socks_ok,
            control_reachable=control_ok,
            tor_version=tor_version,
            circuit_established=circuit_ok,
            exit_check=exit_result,
            errors=tuple(errors),
        )
