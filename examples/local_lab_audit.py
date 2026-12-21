"""Self-contained offline demo of ResilienceAuditor against a local lab server.

Note on real Tor vs. loopback labs:
  Real Tor exit nodes intentionally refuse CONNECT requests to loopback
  addresses (127.0.0.1 / localhost) with SOCKS5 reply 0x02 ("connection not
  allowed by ruleset"). For offline loopback lab audits, this example uses the
  local MockSocks5Server from tests/mocks.py. Against a real Tor daemon, point
  your explicit allowlist at an authorized public staging host or Onion Service.
"""

from __future__ import annotations

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from gc_tor_network import (  # noqa: E402
    AuditLogger,
    RateLimitConfig,
    RateLimiter,
    ResilienceAuditor,
    ScopeGuard,
    ScopePolicy,
    TorConfig,
    TorNetworkClient,
)
from mocks import MockHttpLabServer, MockSocks5Server  # noqa: E402


def main() -> None:
    lab = MockHttpLabServer()
    lab.start()
    socks = MockSocks5Server(host_map={"lab.authorized.test": (lab.host, lab.port)})
    socks.start()
    try:
        config = TorConfig(socks_host=socks.host, socks_port=socks.port, timeout_seconds=5.0)
        policy = ScopePolicy(
            allow_external=True,
            allowed_domains=("lab.authorized.test",),
            allowed_ports=(lab.port,),
        )
        client = TorNetworkClient(
            config=config,
            scope_guard=ScopeGuard(policy),
            rate_limiter=RateLimiter(
                RateLimitConfig(min_interval_seconds=0.05, global_min_interval_seconds=0.0)
            ),
            audit_logger=AuditLogger(),
        )
        auditor = ResilienceAuditor(client)
        report = auditor.audit_url(
            f"http://lab.authorized.test:{lab.port}/health",
            samples=2,
            rotate_stream_between_samples=True,
        )
        print(report.to_markdown())
    finally:
        socks.stop()
        lab.stop()


if __name__ == "__main__":
    main()
