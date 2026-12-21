"""Default-deny syntactic scope validation without local DNS resolution."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
from typing import Union
from urllib.parse import urlsplit

from .exceptions import ScopeViolationError

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

_DEFAULT_PORTS = {
    "http": 80,
    "https": 443,
}


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def _normalize_suffix(suffix: str) -> str:
    return suffix.strip().lower().lstrip(".").rstrip(".")


def _parse_literal_ip(host: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


@dataclass(frozen=True)
class ScopePolicy:
    """Explicit target allowlist policy.

    Defaults to loopback-only access (``allow_external=False``).
    """

    allow_external: bool = False
    allowed_domains: tuple[str, ...] = ("localhost",)
    allowed_domain_suffixes: tuple[str, ...] = ()
    allowed_cidrs: tuple[str, ...] = ("127.0.0.0/8", "::1/128")
    allowed_ports: tuple[int, ...] = (80, 443)

    @classmethod
    def from_json_file(cls, path: str | Path) -> ScopePolicy:
        """Load a ScopePolicy from a JSON file."""
        file_path = Path(path)
        with file_path.open("r", encoding="utf-8") as handle:
            raw = json.load(handle)
        if not isinstance(raw, dict):
            raise ValueError("Allowlist JSON root must be an object")

        allow_external = raw.get("allow_external", False)
        if not isinstance(allow_external, bool):
            raise ValueError("allow_external must be a boolean")

        def _str_tuple(key: str, default: tuple[str, ...]) -> tuple[str, ...]:
            value = raw.get(key, list(default))
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ValueError(f"{key} must be a list of strings")
            return tuple(value)

        ports_raw = raw.get("allowed_ports", [80, 443])
        if not isinstance(ports_raw, list) or not all(
            isinstance(item, int) and not isinstance(item, bool) and 1 <= item <= 65535
            for item in ports_raw
        ):
            raise ValueError("allowed_ports must be a list of valid port integers (1..65535)")

        return cls(
            allow_external=allow_external,
            allowed_domains=_str_tuple("allowed_domains", ("localhost",)),
            allowed_domain_suffixes=_str_tuple("allowed_domain_suffixes", ()),
            allowed_cidrs=_str_tuple("allowed_cidrs", ("127.0.0.0/8", "::1/128")),
            allowed_ports=tuple(ports_raw),
        )


@dataclass(frozen=True)
class ParsedTarget:
    """Validated URL components returned by ScopeGuard."""

    scheme: str
    host: str
    port: int
    path_and_query: str
    sanitized_path: str


class ScopeGuard:
    """Validates outbound URLs strictly against a ScopePolicy.

    Never invokes ``socket.getaddrinfo`` or any other local DNS resolution.
    """

    def __init__(self, policy: ScopePolicy | None = None) -> None:
        self.policy = policy if policy is not None else ScopePolicy()
        self._allowed_domains = frozenset(
            _normalize_domain(d) for d in self.policy.allowed_domains if _normalize_domain(d)
        )
        self._allowed_suffixes = tuple(
            s for s in (_normalize_suffix(raw) for raw in self.policy.allowed_domain_suffixes) if s
        )
        self._allowed_networks: tuple[IPNetwork, ...] = tuple(
            ipaddress.ip_network(cidr, strict=False) for cidr in self.policy.allowed_cidrs
        )
        self._allowed_ports = frozenset(self.policy.allowed_ports)

    def validate_url(self, url: str) -> ParsedTarget:
        """Validate ``url`` against policy and return its normalized components.

        Raises ``ScopeViolationError`` if any rule fails.
        """
        if not isinstance(url, str) or not url.strip():
            raise ScopeViolationError("URL must be a non-empty string")

        parts = urlsplit(url.strip())
        scheme = parts.scheme.lower()
        if scheme not in _DEFAULT_PORTS:
            raise ScopeViolationError(f"Unsupported URL scheme {scheme!r}; only http/https allowed")

        if parts.username is not None or parts.password is not None:
            raise ScopeViolationError("Embedded credentials in target URL are forbidden")

        raw_host = parts.hostname
        if not raw_host:
            raise ScopeViolationError("URL must include a non-empty hostname")

        host = _normalize_domain(raw_host)
        if not host:
            raise ScopeViolationError("URL hostname is empty after normalization")

        try:
            explicit_port = parts.port
        except ValueError as exc:
            raise ScopeViolationError(f"Invalid port in URL: {exc}") from exc

        port = explicit_port if explicit_port is not None else _DEFAULT_PORTS[scheme]
        if self._allowed_ports and port not in self._allowed_ports:
            raise ScopeViolationError(f"Port {port} is not in allowed_ports")

        literal_ip = _parse_literal_ip(host)
        is_loopback = (host == "localhost") or (literal_ip is not None and literal_ip.is_loopback)

        if not is_loopback and not self.policy.allow_external:
            raise ScopeViolationError(
                f"Target {host!r} is non-loopback and policy.allow_external is False"
            )

        if literal_ip is not None:
            if not any(
                literal_ip.version == net.version and literal_ip in net
                for net in self._allowed_networks
            ):
                raise ScopeViolationError(f"IP address {host!r} is not in allowed_cidrs")
        else:
            if not self._is_domain_allowed(host):
                raise ScopeViolationError(
                    f"Domain {host!r} is not matched by allowed_domains or allowed_domain_suffixes"
                )

        sanitized_path = parts.path if parts.path else "/"
        path_and_query = f"{sanitized_path}?{parts.query}" if parts.query else sanitized_path

        return ParsedTarget(
            scheme=scheme,
            host=host,
            port=port,
            path_and_query=path_and_query,
            sanitized_path=sanitized_path,
        )

    def _is_domain_allowed(self, host: str) -> bool:
        if host in self._allowed_domains:
            return True
        for suffix in self._allowed_suffixes:
            if host == suffix or host.endswith(f".{suffix}"):
                return True
        return False
