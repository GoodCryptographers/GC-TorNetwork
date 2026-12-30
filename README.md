# GC-TorNetwork

`GC-TorNetwork` is a pure-Python standard-library wrapper (`>=3.9`, zero third-party runtime dependencies) for **authorized defensive security testing**, **privacy engineering**, and **Tor resilience verification** through a local Tor daemon or Tor Browser instance.

See [SECURITY.md](SECURITY.md) for the authorized-use policy and operational hygiene guidelines before pointing the library at any target.

## Architecture

```
Caller -> TorNetworkClient
             |-- ScopeGuard     (default-deny syntactic allowlist, zero local DNS)
             |-- RateLimiter    (thread-safe concurrency cap + per-host/global intervals)
             |-- socks5h        (fail-closed SOCKS5h, ATYP=0x03 remote DNS, IsolateSOCKSAuth)
             |-- TorController  (ControlPort / Unix socket, CookieAuth/password, 10s NEWNYM cooldown)
             +-- AuditLogger    (thread-safe JSONL with header redaction and query-value stripping)
```

### Key Safeguards
- **Default-deny `ScopeGuard`**: Allows only loopback targets (`localhost`, `127.0.0.0/8`, `::1/128`) unless `allow_external=True` and the target explicitly matches the allowlist. Never calls local DNS resolution (`socket.getaddrinfo`).
- **Fail-closed `socks5h` transport**: Connects exclusively to the local Tor SOCKS5 proxy. Hostnames are always sent with `ATYP=0x03` so DNS resolves over Tor. If the proxy is unreachable, requests immediately raise `TorProxyUnavailableError` rather than falling back to direct connections.
- **Stream isolation by default**: Sends per-session RFC 1929 credentials to leverage Tor's `IsolateSOCKSAuth`, and sends `Connection: close` so keep-alive pools cannot pin stale circuits after identity rotation.
- **Polite `RateLimiter`**: Bounds concurrency and enforces minimum spacing between requests.
- **Sanitized `AuditLogger`**: Writes structured JSONL entries with sensitive headers redacted (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, etc.) and query parameter values omitted.

## Tor Presets

| Preset | Method | Default SOCKS5 | Default ControlPort |
| --- | --- | --- | --- |
| Standalone Tor daemon | `TorConfig.for_tor_daemon()` | `127.0.0.1:9050` | `127.0.0.1:9051` |
| Tor Browser | `TorConfig.for_tor_browser()` | `127.0.0.1:9150` | `127.0.0.1:9151` |

## Local Lab Setup

1. Install Tor locally (for example, `brew install tor` on macOS).
2. Use the repo-local Tor helper script (keeps runtime data, cookies, and logs inside `.local/`, which is git-ignored):
   ```bash
   ./scripts/start_local_tor.sh start
   ./scripts/start_local_tor.sh status
   ./scripts/start_local_tor.sh stop
   ```
   Or copy `config/torrc.example` to your own path and run `tor -f /path/to/torrc`.
3. Copy `config/allowlist.example.json` to `local_allowlist.json` and customize it for your local lab or explicitly authorized targets.

> **Loopback note:** Real Tor exit nodes intentionally reject `CONNECT` requests to loopback addresses (`127.0.0.1`/`localhost`, SOCKS5 error `0x02`). Use the real Tor daemon for authorized public staging hosts, bug bounty targets, or Onion Services, and use `MockSocks5Server` (see `examples/local_lab_audit.py`) for offline loopback lab testing.

## Python API Usage

```python
from gc_tor_network import (
    AuditLogger,
    RateLimitConfig,
    RateLimiter,
    ScopeGuard,
    ScopePolicy,
    TorConfig,
    TorController,
    TorHealthChecker,
    TorNetworkClient,
)

config = TorConfig.for_tor_daemon(control_cookie_path="/path/to/control_auth_cookie")
policy = ScopePolicy.from_json_file("config/allowlist.example.json")
guard = ScopeGuard(policy)
limiter = RateLimiter(RateLimitConfig(min_interval_seconds=0.5, max_concurrency=2))
audit = AuditLogger("audit.jsonl")

with TorController(config) as controller:
    controller.authenticate()
    client = TorNetworkClient(
        config=config,
        scope_guard=guard,
        rate_limiter=limiter,
        audit_logger=audit,
        controller=controller,
    )
    resp = client.get("http://localhost:8000/health")
    print(resp.status_code, resp.latency_ms)

    # Rotate stream isolation token and issue NEWNYM (respects 10s cooldown).
    new_iso = client.rotate_identity(wait_for_cooldown=False)
    print("New isolation ID:", new_iso)

    report = TorHealthChecker(config).run(client=client, verify_exit=False)
    print(report)
```

## CLI Usage

Validate whether a URL is permitted by an allowlist (exit `0` if allowed, `2` if denied):

```bash
PYTHONPATH=src python3 -m gc_tor_network.cli validate-scope \
  --allowlist config/allowlist.example.json \
  --url http://localhost:8000/health
```

Run a local health check (prints JSON):

```bash
PYTHONPATH=src python3 -m gc_tor_network.cli health --preset daemon --cookie-path .local/tor-data/control_auth_cookie
```

Run a low-noise privacy and Tor resilience audit against an explicitly authorized target (`1..5` samples):

```bash
PYTHONPATH=src python3 -m gc_tor_network.cli audit \
  --allowlist local_allowlist.json \
  --url https://authorized-target.example/health \
  --samples 2 \
  --isolate-each \
  --format markdown \
  --output audit-report.md
```

Run the self-contained offline lab demo:

```bash
PYTHONPATH=src python3 examples/local_lab_audit.py
```

When reporting a verified finding on an authorized target, use [docs/DISCLOSURE_TEMPLATE.md](docs/DISCLOSURE_TEMPLATE.md).

When installed (`pip install -e .`), the same CLI is available as `gc-tor-check`.

## Running Tests

The test suite is completely offline and uses local mock SOCKS5, Tor ControlPort, and HTTP lab servers:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Or with pytest (7.0+, a dev-only tool, never a runtime dependency) from the repo root. `pyproject.toml` puts `src` and `tests` on the import path, so neither `PYTHONPATH` nor an install is needed:

```bash
python3 -m pytest -q
```
