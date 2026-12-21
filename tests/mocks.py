"""Offline local mock servers for SOCKS5h, Tor ControlPort, and HTTP lab tests."""

from __future__ import annotations

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import socket
import struct
import threading
from typing import Callable


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = b""
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF")
        buf += chunk
    return buf


@dataclass
class RecordedSocksRequest:
    method: int
    username: str | None
    password: str | None
    atyp: int
    target_host: str
    target_port: int


class MockSocks5Server:
    """Threaded loopback SOCKS5 server that captures requests and tunnels locally."""

    def __init__(
        self,
        forward_target: tuple[str, int] | None = None,
        *,
        host_map: dict[str, tuple[str, int]] | None = None,
    ) -> None:
        self.forward_target = forward_target
        self.host_map = host_map or {}
        self.requests: list[RecordedSocksRequest] = []
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind(("127.0.0.1", 0))
        self._server_sock.listen(16)
        self._server_sock.settimeout(0.2)
        self.host, self.port = self._server_sock.getsockname()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._client_threads: list[threading.Thread] = []

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        try:
            self._server_sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        for thread in list(self._client_threads):
            thread.join(timeout=0.5)

    def _serve(self) -> None:
        while not self._stop_event.is_set():
            try:
                client_sock, _ = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            worker = threading.Thread(target=self._handle_client, args=(client_sock,), daemon=True)
            self._client_threads.append(worker)
            worker.start()

    def _handle_client(self, client_sock: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client_sock.settimeout(2.0)
            ver, nmethods = _recv_exact(client_sock, 2)
            if ver != 5:
                return
            methods = _recv_exact(client_sock, nmethods)

            username: str | None = None
            password: str | None = None
            if 2 in methods:
                selected_method = 2
                client_sock.sendall(bytes([5, 2]))
                auth_ver = _recv_exact(client_sock, 1)[0]
                ulen = _recv_exact(client_sock, 1)[0]
                username = _recv_exact(client_sock, ulen).decode("utf-8")
                plen = _recv_exact(client_sock, 1)[0]
                password = _recv_exact(client_sock, plen).decode("utf-8")
                if auth_ver != 1:
                    client_sock.sendall(bytes([1, 1]))
                    return
                client_sock.sendall(bytes([1, 0]))
            elif 0 in methods:
                selected_method = 0
                client_sock.sendall(bytes([5, 0]))
            else:
                client_sock.sendall(bytes([5, 0xFF]))
                return

            # Health check clients may disconnect right after greeting.
            try:
                header = _recv_exact(client_sock, 4)
            except (ConnectionError, OSError):
                return

            req_ver, cmd, _rsv, atyp = header
            if req_ver != 5 or cmd != 1:
                client_sock.sendall(bytes([5, 7, 0, 1]) + b"\x00\x00\x00\x00\x00\x00")
                return

            if atyp == 1:
                target_host = str(ipaddress.IPv4Address(_recv_exact(client_sock, 4)))
            elif atyp == 4:
                target_host = str(ipaddress.IPv6Address(_recv_exact(client_sock, 16)))
            elif atyp == 3:
                dlen = _recv_exact(client_sock, 1)[0]
                target_host = _recv_exact(client_sock, dlen).decode("utf-8")
            else:
                client_sock.sendall(bytes([5, 8, 0, 1]) + b"\x00\x00\x00\x00\x00\x00")
                return

            target_port = struct.unpack("!H", _recv_exact(client_sock, 2))[0]

            with self._lock:
                self.requests.append(
                    RecordedSocksRequest(
                        method=selected_method,
                        username=username,
                        password=password,
                        atyp=atyp,
                        target_host=target_host,
                        target_port=target_port,
                    )
                )

            dest = self.host_map.get(target_host, self.forward_target)
            if dest is None:
                dest = (target_host, target_port)

            upstream = socket.create_connection(dest, timeout=2.0)
            upstream.settimeout(2.0)
            client_sock.sendall(bytes([5, 0, 0, 1]) + b"\x7f\x00\x00\x01\x00\x00")

            t1 = threading.Thread(target=self._pipe, args=(client_sock, upstream), daemon=True)
            t2 = threading.Thread(target=self._pipe, args=(upstream, client_sock), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=2.0)
            t2.join(timeout=2.0)
        except (OSError, ConnectionError):
            pass
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            try:
                client_sock.close()
            except OSError:
                pass

    @staticmethod
    def _pipe(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(4096)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class MockTorControlServer:
    """Threaded loopback Tor ControlPort simulator."""

    def __init__(
        self,
        *,
        expected_cookie: bytes | None = None,
        expected_password: str | None = None,
        tor_version: str = "0.4.8.12",
        circuit_established: bool = True,
    ) -> None:
        self.expected_cookie = expected_cookie
        self.expected_password = expected_password
        self.tor_version = tor_version
        self.circuit_established = circuit_established
        self.commands: list[str] = []
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind(("127.0.0.1", 0))
        self._server_sock.listen(8)
        self._server_sock.settimeout(0.2)
        self.host, self.port = self._server_sock.getsockname()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._client_threads: list[threading.Thread] = []

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        try:
            self._server_sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        for thread in list(self._client_threads):
            thread.join(timeout=0.5)

    def _serve(self) -> None:
        while not self._stop_event.is_set():
            try:
                client_sock, _ = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            worker = threading.Thread(target=self._handle_client, args=(client_sock,), daemon=True)
            self._client_threads.append(worker)
            worker.start()

    def _handle_client(self, client_sock: socket.socket) -> None:
        authenticated = False
        reader = None
        try:
            client_sock.settimeout(2.0)
            reader = client_sock.makefile("rb")
            while not self._stop_event.is_set():
                raw = reader.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                with self._lock:
                    self.commands.append(line)

                if line == "QUIT":
                    client_sock.sendall(b"250 closing connection\r\n")
                    break

                if line.startswith("AUTHENTICATE"):
                    arg = line[len("AUTHENTICATE") :].strip()
                    if self.expected_cookie is not None:
                        if arg.upper() == self.expected_cookie.hex().upper():
                            authenticated = True
                            client_sock.sendall(b"250 OK\r\n")
                        else:
                            client_sock.sendall(b"515 Authentication failed: Wrong length/value\r\n")
                    elif self.expected_password is not None:
                        expected_quoted = (
                            '"'
                            + self.expected_password.replace("\\", "\\\\").replace('"', '\\"')
                            + '"'
                        )
                        if arg == expected_quoted:
                            authenticated = True
                            client_sock.sendall(b"250 OK\r\n")
                        else:
                            client_sock.sendall(b"515 Authentication failed: Password mismatch\r\n")
                    else:
                        authenticated = True
                        client_sock.sendall(b"250 OK\r\n")
                    continue

                if not authenticated:
                    client_sock.sendall(b"514 Authentication required.\r\n")
                    continue

                if line == "GETINFO version":
                    resp = f"250-version={self.tor_version}\r\n250 OK\r\n"
                    client_sock.sendall(resp.encode("utf-8"))
                elif line == "GETINFO status/circuit-established":
                    val = "1" if self.circuit_established else "0"
                    resp = f"250-status/circuit-established={val}\r\n250 OK\r\n"
                    client_sock.sendall(resp.encode("utf-8"))
                elif line == "GETINFO multiline/sample":
                    resp = "250+multiline/sample=\r\nline1\r\n..dotted\r\n.\r\n250 OK\r\n"
                    client_sock.sendall(resp.encode("utf-8"))
                elif line == "SIGNAL NEWNYM":
                    client_sock.sendall(b"250 OK\r\n")
                else:
                    client_sock.sendall(b"552 Unrecognized command\r\n")
        except OSError:
            pass
        finally:
            if reader is not None:
                try:
                    reader.close()
                except OSError:
                    pass
            try:
                client_sock.close()
            except OSError:
                pass


class MockHttpLabServer:
    """Threaded loopback HTTP echo server for authorized lab testing."""

    def __init__(self, redirect_location_fn: Callable[[str], str] | None = None) -> None:
        self.redirect_location_fn = redirect_location_fn
        self.request_count = 0
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args) -> None:  # noqa: A002
                return

            def _respond(self, method: str) -> None:
                with parent._lock:
                    parent.request_count += 1

                length = int(self.headers.get("Content-Length", "0"))
                req_body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""

                if self.path.startswith("/redirect"):
                    loc = (
                        parent.redirect_location_fn(self.path)
                        if parent.redirect_location_fn
                        else "/echo"
                    )
                    self.send_response(302)
                    self.send_header("Location", loc)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                payload = json.dumps(
                    {
                        "method": method,
                        "path": self.path,
                        "headers": {k: v for k, v in self.headers.items()},
                        "body": req_body,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(payload)

            def do_GET(self) -> None:
                self._respond("GET")

            def do_HEAD(self) -> None:
                self._respond("HEAD")

            def do_POST(self) -> None:
                self._respond("POST")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)
