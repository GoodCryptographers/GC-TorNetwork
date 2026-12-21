"""Minimal Tor ControlPort client using the Python standard library."""

from __future__ import annotations

from pathlib import Path
import socket
import threading
import time
from typing import Callable

from .config import TorConfig
from .exceptions import TorControlError, TorCooldownError


def _escape_control_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


class TorController:
    """Connects to Tor's ControlPort (TCP loopback or Unix domain socket).

    Supports cookie authentication, password authentication, ``GETINFO``
    health queries, and cooldown-enforced ``SIGNAL NEWNYM``.
    """

    def __init__(
        self,
        config: TorConfig | None = None,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        self.config = config if config is not None else TorConfig.for_tor_daemon()
        self._clock = clock if clock is not None else time.monotonic
        self._sleeper = sleeper if sleeper is not None else time.sleep
        self._sock: socket.socket | None = None
        self._reader = None
        self._lock = threading.Lock()
        self._last_newnym: float | None = None

    def __enter__(self) -> TorController:
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @property
    def connected(self) -> bool:
        return self._sock is not None

    def connect(self) -> None:
        """Open a connection to the configured ControlSocket or ControlPort."""
        with self._lock:
            if self._sock is not None:
                return
            try:
                if self.config.control_socket_path is not None:
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.settimeout(self.config.timeout_seconds)
                    sock.connect(self.config.control_socket_path)
                else:
                    sock = socket.create_connection(
                        (self.config.control_host, self.config.control_port),
                        timeout=self.config.timeout_seconds,
                    )
                    sock.settimeout(self.config.timeout_seconds)
                self._sock = sock
                self._reader = sock.makefile("rb")
            except OSError as exc:
                raise TorControlError(f"Failed to connect to Tor ControlPort: {exc}") from exc

    def close(self) -> None:
        """Close the ControlPort connection gracefully."""
        with self._lock:
            sock = self._sock
            reader = self._reader
            self._sock = None
            self._reader = None

            if sock is not None:
                try:
                    sock.sendall(b"QUIT\r\n")
                except OSError:
                    pass
            if reader is not None:
                try:
                    reader.close()
                except OSError:
                    pass
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _send_command(self, command: str) -> list[str]:
        with self._lock:
            if self._sock is None or self._reader is None:
                raise TorControlError("TorController is not connected")
            try:
                self._sock.sendall(f"{command}\r\n".encode("utf-8"))
                return self._read_response_locked()
            except OSError as exc:
                raise TorControlError(f"Tor ControlPort I/O error: {exc}") from exc

    def _read_response_locked(self) -> list[str]:
        assert self._reader is not None
        lines: list[str] = []
        while True:
            raw_line = self._reader.readline()
            if not raw_line:
                raise TorControlError("Unexpected EOF from Tor ControlPort")
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if len(line) < 4:
                raise TorControlError(f"Malformed Tor ControlPort reply line: {line!r}")

            status_code = line[:3]
            sep = line[3]
            payload = line[4:]

            if status_code != "250":
                raise TorControlError(f"Tor ControlPort returned error {status_code}: {payload}")

            if sep == "-":
                lines.append(payload)
            elif sep == "+":
                block_lines = [payload]
                while True:
                    data_raw = self._reader.readline()
                    if not data_raw:
                        raise TorControlError("Unexpected EOF inside Tor ControlPort data block")
                    data_line = data_raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    if data_line == ".":
                        break
                    # Un-dot-stuff leading periods per Tor control-spec.
                    if data_line.startswith("."):
                        data_line = data_line[1:]
                    block_lines.append(data_line)
                lines.append("\n".join(block_lines))
            elif sep == " ":
                lines.append(payload)
                return lines
            else:
                raise TorControlError(f"Invalid Tor ControlPort reply separator: {sep!r}")

    def authenticate(self) -> None:
        """Authenticate using configured cookie file, password, or null auth."""
        if self.config.control_cookie_path is not None:
            try:
                cookie_bytes = Path(self.config.control_cookie_path).read_bytes()
            except OSError as exc:
                raise TorControlError(
                    f"Unable to read ControlPort cookie file {self.config.control_cookie_path!r}: {exc}"
                ) from exc
            cookie_hex = cookie_bytes.hex().upper()
            self._send_command(f"AUTHENTICATE {cookie_hex}")
        elif self.config.control_password is not None:
            escaped = _escape_control_string(self.config.control_password)
            self._send_command(f'AUTHENTICATE "{escaped}"')
        else:
            self._send_command("AUTHENTICATE")

    def get_info(self, key: str) -> str:
        """Query a ``GETINFO`` key and return its value."""
        if not key or any(ch.isspace() for ch in key):
            raise ValueError(f"Invalid GETINFO key: {key!r}")
        lines = self._send_command(f"GETINFO {key}")
        prefix = f"{key}="
        for line in lines:
            if line.startswith(prefix):
                return line[len(prefix) :]
        raise TorControlError(f"GETINFO response missing key {key!r}: {lines!r}")

    def get_version(self) -> str:
        """Return the Tor daemon version string."""
        return self.get_info("version")

    def is_circuit_established(self) -> bool:
        """Return True if Tor reports an established circuit."""
        return self.get_info("status/circuit-established") == "1"

    def signal_newnym(self, wait_for_cooldown: bool = False) -> bool:
        """Send ``SIGNAL NEWNYM`` while enforcing the configured cooldown."""
        cooldown = self.config.newnym_cooldown_seconds
        if self._last_newnym is not None and cooldown > 0:
            elapsed = self._clock() - self._last_newnym
            remaining = cooldown - elapsed
            if remaining > 0:
                if wait_for_cooldown:
                    self._sleeper(remaining)
                else:
                    raise TorCooldownError(
                        f"SIGNAL NEWNYM cooldown active; wait {remaining:.2f}s before retrying"
                    )
        self._send_command("SIGNAL NEWNYM")
        self._last_newnym = self._clock()
        return True
