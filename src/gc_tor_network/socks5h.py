"""Fail-closed SOCKS5h socket dialer and http.client connection classes."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import struct
from typing import Any

from .exceptions import TorProxyUnavailableError, TorSocksError

_SOCKS_VERSION = 0x05
_AUTH_NONE = 0x00
_AUTH_USERPASS = 0x02
_AUTH_NO_ACCEPTABLE = 0xFF
_RFC1929_VERSION = 0x01
_CMD_CONNECT = 0x01
_ATYP_IPV4 = 0x01
_ATYP_DOMAIN = 0x03
_ATYP_IPV6 = 0x04

_REPLY_REASONS = {
    0x00: "succeeded",
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    """Read exactly ``count`` bytes from ``sock`` or raise TorSocksError."""
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            raise TorSocksError(f"Unexpected EOF from SOCKS5 proxy (needed {remaining} more bytes)")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _encode_target_address(target_host: str) -> bytes:
    normalized = target_host.strip()
    if not normalized:
        raise TorSocksError("Target host cannot be empty")

    try:
        ip_obj = ipaddress.ip_address(normalized)
    except ValueError:
        host_bytes = normalized.encode("utf-8")
        if not (1 <= len(host_bytes) <= 255):
            raise TorSocksError(f"Target hostname UTF-8 length must be 1..255 bytes, got {len(host_bytes)}")
        return bytes([_ATYP_DOMAIN, len(host_bytes)]) + host_bytes

    if ip_obj.version == 4:
        return bytes([_ATYP_IPV4]) + ip_obj.packed
    return bytes([_ATYP_IPV6]) + ip_obj.packed


def open_socks5h_socket(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    timeout: float = 30.0,
    username: str | None = None,
    password: str | None = None,
) -> socket.socket:
    """Open a TCP stream to ``target_host:target_port`` through a SOCKS5h proxy.

    Hostnames are always transmitted with ``ATYP=0x03`` so DNS resolution is
    delegated to Tor. Never falls back to direct connections.
    """
    if not (1 <= target_port <= 65535):
        raise TorSocksError(f"Invalid target port: {target_port}")

    use_auth = username is not None
    if use_auth:
        user_bytes = username.encode("utf-8")
        pass_bytes = (password if password is not None else "").encode("utf-8")
        if not (1 <= len(user_bytes) <= 255):
            raise TorSocksError("SOCKS5 username must be 1..255 UTF-8 bytes")
        if not (1 <= len(pass_bytes) <= 255):
            raise TorSocksError("SOCKS5 password must be 1..255 UTF-8 bytes")

    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    except OSError as exc:
        raise TorProxyUnavailableError(
            f"Tor SOCKS5 proxy at {proxy_host}:{proxy_port} is unreachable: {exc}"
        ) from exc

    try:
        sock.settimeout(timeout)

        # 1. SOCKS5 greeting
        if use_auth:
            sock.sendall(bytes([_SOCKS_VERSION, 1, _AUTH_USERPASS]))
            ver, method = _recv_exact(sock, 2)
            if ver != _SOCKS_VERSION or method != _AUTH_USERPASS:
                if method == _AUTH_NO_ACCEPTABLE:
                    raise TorSocksError("SOCKS5 proxy rejected username/password auth method")
                raise TorSocksError(
                    f"Unexpected SOCKS5 auth selection: version={ver}, method={method}"
                )
            # RFC 1929 subnegotiation
            auth_req = (
                bytes([_RFC1929_VERSION, len(user_bytes)])
                + user_bytes
                + bytes([len(pass_bytes)])
                + pass_bytes
            )
            sock.sendall(auth_req)
            auth_ver, auth_status = _recv_exact(sock, 2)
            if auth_ver != _RFC1929_VERSION or auth_status != 0x00:
                raise TorSocksError(
                    f"SOCKS5 RFC 1929 authentication failed: version={auth_ver}, status={auth_status}"
                )
        else:
            sock.sendall(bytes([_SOCKS_VERSION, 1, _AUTH_NONE]))
            ver, method = _recv_exact(sock, 2)
            if ver != _SOCKS_VERSION or method != _AUTH_NONE:
                raise TorSocksError(
                    f"Unexpected SOCKS5 no-auth selection: version={ver}, method={method}"
                )

        # 2. SOCKS5 CONNECT request (ATYP=0x03 for domains -> remote DNS resolution)
        addr_payload = _encode_target_address(target_host)
        connect_req = (
            bytes([_SOCKS_VERSION, _CMD_CONNECT, 0x00])
            + addr_payload
            + struct.pack("!H", target_port)
        )
        sock.sendall(connect_req)

        # 3. SOCKS5 reply
        ver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if ver != _SOCKS_VERSION:
            raise TorSocksError(f"Invalid SOCKS5 reply version: {ver}")
        if rep != 0x00:
            reason = _REPLY_REASONS.get(rep, f"error code 0x{rep:02x}")
            raise TorSocksError(f"SOCKS5 CONNECT failed: {reason}")

        if atyp == _ATYP_IPV4:
            _recv_exact(sock, 4 + 2)
        elif atyp == _ATYP_IPV6:
            _recv_exact(sock, 16 + 2)
        elif atyp == _ATYP_DOMAIN:
            domain_len = _recv_exact(sock, 1)[0]
            _recv_exact(sock, domain_len + 2)
        else:
            raise TorSocksError(f"Unsupported SOCKS5 reply ATYP: {atyp}")

        return sock
    except TorSocksError:
        sock.close()
        raise
    except OSError as exc:
        sock.close()
        raise TorSocksError(f"SOCKS5 handshake I/O error: {exc}") from exc


class TorHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that routes strictly through a local SOCKS5h proxy."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout: float = 30.0,
        *,
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 9050,
        socks_username: str | None = None,
        socks_password: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, **kwargs)
        self._proxy_host = proxy_host
        self._proxy_port = proxy_port
        self._socks_username = socks_username
        self._socks_password = socks_password

    def connect(self) -> None:
        # Never call super().connect(); always dial the SOCKS5h proxy directly.
        self.sock = open_socks5h_socket(
            proxy_host=self._proxy_host,
            proxy_port=self._proxy_port,
            target_host=self.host,
            target_port=self.port,
            timeout=self.timeout if self.timeout is not None else 30.0,
            username=self._socks_username,
            password=self._socks_password,
        )


class TorHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that tunnels TLS strictly through a local SOCKS5h proxy."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout: float = 30.0,
        context: ssl.SSLContext | None = None,
        *,
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 9050,
        socks_username: str | None = None,
        socks_password: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context, **kwargs)
        self._proxy_host = proxy_host
        self._proxy_port = proxy_port
        self._socks_username = socks_username
        self._socks_password = socks_password

    def connect(self) -> None:
        # Never call super().connect(); always dial the SOCKS5h proxy directly.
        raw_sock = open_socks5h_socket(
            proxy_host=self._proxy_host,
            proxy_port=self._proxy_port,
            target_host=self.host,
            target_port=self.port,
            timeout=self.timeout if self.timeout is not None else 30.0,
            username=self._socks_username,
            password=self._socks_password,
        )
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise
