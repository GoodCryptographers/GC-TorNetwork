"""Unit tests for RateLimiter."""

from __future__ import annotations

import threading
import time
import unittest

from gc_tor_network.rate_limiter import RateLimitConfig, RateLimiter


class TestRateLimiter(unittest.TestCase):
    def test_per_host_and_global_intervals_with_fake_clock(self) -> None:
        now = [100.0]
        sleeps: list[float] = []

        def fake_clock() -> float:
            return now[0]

        def fake_sleep(seconds: float) -> None:
            sleeps.append(round(seconds, 6))
            now[0] += seconds

        limiter = RateLimiter(
            RateLimitConfig(
                min_interval_seconds=0.5,
                global_min_interval_seconds=0.2,
                max_concurrency=2,
            ),
            clock=fake_clock,
            sleeper=fake_sleep,
        )

        with limiter.acquire("a.test"):
            pass
        # Second host hits global interval (0.2s).
        with limiter.acquire("b.test"):
            pass
        # First host still waits until 100.5s (0.3s remaining from 100.2s).
        with limiter.acquire("a.test"):
            pass

        self.assertEqual(sleeps, [0.2, 0.3])

    def test_max_concurrency_enforced(self) -> None:
        limiter = RateLimiter(
            RateLimitConfig(
                min_interval_seconds=0.0,
                global_min_interval_seconds=0.0,
                max_concurrency=2,
            )
        )
        lock = threading.Lock()
        active = 0
        peak = 0

        def worker() -> None:
            nonlocal active, peak
            with limiter.acquire("localhost"):
                with lock:
                    active += 1
                    peak = max(peak, active)
                time.sleep(0.05)
                with lock:
                    active -= 1

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=2.0)

        self.assertLessEqual(peak, 2)


if __name__ == "__main__":
    unittest.main()
