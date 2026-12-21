"""Command-line interface for scope validation and Tor health checks."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from .audit_log import AuditLogger
from .client import TorNetworkClient
from .config import TorConfig
from .exceptions import ScopeViolationError
from .health import TorHealthChecker
from .resilience import ResilienceAuditor
from .scope_guard import ScopeGuard, ScopePolicy


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gc-tor-check",
        description="GC-TorNetwork scope validator and local Tor health diagnostics",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser(
        "validate-scope",
        help="Validate whether a URL is permitted by an allowlist JSON policy",
    )
    validate_parser.add_argument("--allowlist", required=True, help="Path to allowlist JSON file")
    validate_parser.add_argument("--url", required=True, help="Target URL to validate")

    health_parser = subparsers.add_parser(
        "health",
        help="Check local Tor SOCKS5 proxy, ControlPort, and optional exit verification",
    )
    health_parser.add_argument(
        "--preset",
        choices=("daemon", "browser"),
        default="daemon",
        help="Port preset: daemon (9050/9051) or browser (9150/9151)",
    )
    health_parser.add_argument("--socks-port", type=int, default=None, help="Override SOCKS5 port")
    health_parser.add_argument(
        "--control-port", type=int, default=None, help="Override ControlPort"
    )
    health_parser.add_argument(
        "--cookie-path", default=None, help="Path to Tor ControlPort cookie file"
    )
    health_parser.add_argument(
        "--allowlist", default=None, help="Path to allowlist JSON file (required for --verify-exit)"
    )
    health_parser.add_argument(
        "--verify-exit",
        action="store_true",
        help="Attempt exit IP verification through TorNetworkClient (respects allowlist)",
    )

    audit_parser = subparsers.add_parser(
        "audit",
        help="Run a low-noise privacy and Tor resilience audit against an authorized URL",
    )
    audit_parser.add_argument("--allowlist", required=True, help="Path to allowlist JSON file")
    audit_parser.add_argument("--url", required=True, help="Authorized target URL to audit")
    audit_parser.add_argument(
        "--preset",
        choices=("daemon", "browser"),
        default="daemon",
        help="Port preset: daemon (9050/9051) or browser (9150/9151)",
    )
    audit_parser.add_argument("--socks-port", type=int, default=None, help="Override SOCKS5 port")
    audit_parser.add_argument(
        "--samples",
        type=int,
        default=1,
        help=f"Number of probe samples (1..{ResilienceAuditor.MAX_SAMPLES})",
    )
    audit_parser.add_argument(
        "--isolate-each",
        action="store_true",
        help="Use fresh SOCKS5 stream isolation credentials between samples",
    )
    audit_parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Output report format",
    )
    audit_parser.add_argument(
        "--output",
        default=None,
        help="Optional file path to write the rendered report",
    )
    audit_parser.add_argument(
        "--audit-log",
        default=None,
        help="Optional JSONL audit log path",
    )
    return parser


def _cmd_validate_scope(args: argparse.Namespace) -> int:
    try:
        policy = ScopePolicy.from_json_file(args.allowlist)
    except (OSError, ValueError) as exc:
        print(json.dumps({"allowed": False, "error": f"Invalid allowlist: {exc}"}))
        return 1

    guard = ScopeGuard(policy)
    try:
        target = guard.validate_url(args.url)
    except ScopeViolationError as exc:
        print(json.dumps({"allowed": False, "url": args.url, "reason": str(exc)}))
        return 2

    print(
        json.dumps(
            {
                "allowed": True,
                "url": args.url,
                "scheme": target.scheme,
                "host": target.host,
                "port": target.port,
                "path": target.sanitized_path,
            }
        )
    )
    return 0


def _cmd_health(args: argparse.Namespace) -> int:
    overrides = {}
    if args.socks_port is not None:
        overrides["socks_port"] = args.socks_port
    if args.control_port is not None:
        overrides["control_port"] = args.control_port
    if args.cookie_path is not None:
        overrides["control_cookie_path"] = args.cookie_path

    if args.preset == "browser":
        config = TorConfig.for_tor_browser(**overrides)
    else:
        config = TorConfig.for_tor_daemon(**overrides)

    client: TorNetworkClient | None = None
    if args.verify_exit:
        if args.allowlist:
            policy = ScopePolicy.from_json_file(args.allowlist)
            guard = ScopeGuard(policy)
        else:
            guard = ScopeGuard()
        client = TorNetworkClient(config=config, scope_guard=guard)

    report = TorHealthChecker(config).run(client=client, verify_exit=args.verify_exit)
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    return 0 if not report.errors else 1


def _cmd_audit(args: argparse.Namespace) -> int:
    if not (1 <= args.samples <= ResilienceAuditor.MAX_SAMPLES):
        print(
            json.dumps(
                {
                    "error": f"samples must be between 1 and {ResilienceAuditor.MAX_SAMPLES}, got {args.samples}"
                }
            )
        )
        return 1

    try:
        policy = ScopePolicy.from_json_file(args.allowlist)
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": f"Invalid allowlist: {exc}"}))
        return 1

    overrides = {}
    if args.socks_port is not None:
        overrides["socks_port"] = args.socks_port

    if args.preset == "browser":
        config = TorConfig.for_tor_browser(**overrides)
    else:
        config = TorConfig.for_tor_daemon(**overrides)

    client = TorNetworkClient(
        config=config,
        scope_guard=ScopeGuard(policy),
        audit_logger=AuditLogger(args.audit_log),
    )
    auditor = ResilienceAuditor(client)

    try:
        report = auditor.audit_url(
            args.url,
            samples=args.samples,
            rotate_stream_between_samples=args.isolate_each,
        )
    except ScopeViolationError as exc:
        print(json.dumps({"allowed": False, "url": args.url, "reason": str(exc)}))
        return 2
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}))
        return 1

    if args.format == "markdown":
        rendered = report.to_markdown()
    else:
        rendered = json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")

    if report.success_count == 0 and report.blocked_count == 0:
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "validate-scope":
        return _cmd_validate_scope(args)
    if args.command == "health":
        return _cmd_health(args)
    if args.command == "audit":
        return _cmd_audit(args)
    parser.error(f"Unknown command: {args.command}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
