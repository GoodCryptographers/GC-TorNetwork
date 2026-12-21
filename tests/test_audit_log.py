"""Unit tests for AuditLogger and header sanitization."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import unittest

from gc_tor_network.audit_log import AuditLogger, sanitize_headers


class TestAuditLogger(unittest.TestCase):
    def test_sanitize_headers_case_insensitive(self) -> None:
        headers = {
            "Authorization": "Bearer secret",
            "cookie": "session=abc",
            "X-API-KEY": "12345",
            "Accept": "application/json",
        }
        sanitized = sanitize_headers(headers)
        self.assertEqual(sanitized["Authorization"], "[REDACTED]")
        self.assertEqual(sanitized["cookie"], "[REDACTED]")
        self.assertEqual(sanitized["X-API-KEY"], "[REDACTED]")
        self.assertEqual(sanitized["Accept"], "application/json")

    def test_jsonl_output_omits_query_values_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "audit.jsonl"
            logger = AuditLogger(log_path)

            logger.record_request(
                method="get",
                scheme="http",
                host="lab.authorized.test",
                port=8080,
                path="/echo",
                status_code=200,
                latency_ms=12.3456,
                isolation_id="iso1",
                outcome="ok",
                request_headers={"Authorization": "Bearer topsecret", "User-Agent": "gc-test"},
                query_keys=["secret", "page", "secret"],
            )

            raw_lines = log_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(raw_lines), 1)
            self.assertNotIn("topsecret", raw_lines[0])
            entry = json.loads(raw_lines[0])
            self.assertEqual(entry["method"], "GET")
            self.assertEqual(entry["target"], "http://lab.authorized.test:8080/echo")
            self.assertEqual(entry["query_keys"], ["page", "secret"])
            self.assertEqual(entry["sanitized_headers"]["Authorization"], "[REDACTED]")
            self.assertEqual(entry["sanitized_headers"]["User-Agent"], "gc-test")

    def test_thread_safe_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "audit.jsonl"
            logger = AuditLogger(log_path)

            def writer(idx: int) -> None:
                logger.record_request(
                    method="GET",
                    scheme="http",
                    host="localhost",
                    port=8000,
                    path=f"/item/{idx}",
                    status_code=200,
                    latency_ms=1.0,
                    isolation_id=f"iso-{idx}",
                    outcome="ok",
                )

            threads = [threading.Thread(target=writer, args=(i,)) for i in range(20)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=2.0)

            lines = log_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 20)
            for line in lines:
                parsed = json.loads(line)
                self.assertEqual(parsed["outcome"], "ok")


if __name__ == "__main__":
    unittest.main()
