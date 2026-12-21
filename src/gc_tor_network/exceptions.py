"""Exception hierarchy for GC-TorNetwork."""

from __future__ import annotations


class TorNetworkError(Exception):
    """Base exception for all GC-TorNetwork errors."""


class ScopeViolationError(TorNetworkError):
    """Raised when a target URL or redirect falls outside the authorized allowlist."""


class TorProxyUnavailableError(TorNetworkError):
    """Raised when the local Tor SOCKS5 proxy cannot be reached (fail-closed)."""


class TorSocksError(TorNetworkError):
    """Raised when the SOCKS5 handshake or CONNECT negotiation fails."""


class TorControlError(TorNetworkError):
    """Raised when communicating with or authenticating to the Tor ControlPort fails."""


class TorCooldownError(TorControlError):
    """Raised when SIGNAL NEWNYM is requested before the cooldown period elapses."""
