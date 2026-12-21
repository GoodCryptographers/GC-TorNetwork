"""Configuration models for local Tor daemon and Tor Browser connections."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from typing import Any


def _is_loopback_host(host: str) -> bool:
    normalized = host.strip().lower().rstrip(".")
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _validate_port(name: str, port: int) -> None:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"{name} must be an integer between 1 and 65535, got {port!r}")


@dataclass(frozen=True)
class TorConfig:
    """Connection configuration for a local Tor SOCKS5 proxy and ControlPort.

    By default, both ``socks_host`` and ``control_host`` must be loopback
    addresses unless ``allow_non_loopback_proxy=True`` is explicitly set.
    """

    socks_host: str = "127.0.0.1"
    socks_port: int = 9050
    control_host: str = "127.0.0.1"
    control_port: int = 9051
    control_socket_path: str | None = None
    control_cookie_path: str | None = None
    control_password: str | None = None
    timeout_seconds: float = 30.0
    newnym_cooldown_seconds: float = 10.0
    allow_non_loopback_proxy: bool = False

    def __post_init__(self) -> None:
        _validate_port("socks_port", self.socks_port)
        _validate_port("control_port", self.control_port)
        if not self.socks_host or not self.socks_host.strip():
            raise ValueError("socks_host must be a non-empty string")
        if not self.control_host or not self.control_host.strip():
            raise ValueError("control_host must be a non-empty string")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if self.newnym_cooldown_seconds < 0:
            raise ValueError("newnym_cooldown_seconds cannot be negative")
        if not self.allow_non_loopback_proxy:
            if not _is_loopback_host(self.socks_host):
                raise ValueError(
                    f"Refusing non-loopback socks_host {self.socks_host!r} "
                    "unless allow_non_loopback_proxy=True"
                )
            if self.control_socket_path is None and not _is_loopback_host(self.control_host):
                raise ValueError(
                    f"Refusing non-loopback control_host {self.control_host!r} "
                    "unless allow_non_loopback_proxy=True"
                )

    @classmethod
    def for_tor_daemon(cls, **overrides: Any) -> TorConfig:
        """Preset for a standalone local Tor daemon (9050 / 9051)."""
        defaults: dict[str, Any] = {
            "socks_host": "127.0.0.1",
            "socks_port": 9050,
            "control_host": "127.0.0.1",
            "control_port": 9051,
        }
        defaults.update(overrides)
        return cls(**defaults)

    @classmethod
    def for_tor_browser(cls, **overrides: Any) -> TorConfig:
        """Preset for a running local Tor Browser instance (9150 / 9151)."""
        defaults: dict[str, Any] = {
            "socks_host": "127.0.0.1",
            "socks_port": 9150,
            "control_host": "127.0.0.1",
            "control_port": 9151,
        }
        defaults.update(overrides)
        return cls(**defaults)
