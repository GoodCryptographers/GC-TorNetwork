"""Thread-safe polite rate limiting and concurrency control."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import threading
import time
from typing import Callable, Iterator


@dataclass(frozen=True)
class RateLimitConfig:
    """Rate-limit settings applied to outbound authorized requests."""

    min_interval_seconds: float = 0.5
    global_min_interval_seconds: float = 0.1
    max_concurrency: int = 2

    def __post_init__(self) -> None:
        if self.min_interval_seconds < 0:
            raise ValueError("min_interval_seconds cannot be negative")
        if self.global_min_interval_seconds < 0:
            raise ValueError("global_min_interval_seconds cannot be negative")
        if isinstance(self.max_concurrency, bool) or self.max_concurrency < 1:
            raise ValueError("max_concurrency must be an integer >= 1")


class RateLimiter:
    """Enforces concurrency caps plus per-host and global minimum intervals."""

    def __init__(
        self,
        config: RateLimitConfig | None = None,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        self.config = config if config is not None else RateLimitConfig()
        self._clock = clock if clock is not None else time.monotonic
        self._sleeper = sleeper if sleeper is not None else time.sleep
        self._semaphore = threading.BoundedSemaphore(self.config.max_concurrency)
        self._lock = threading.Lock()
        self._next_global_time: float | None = None
        self._next_host_time: dict[str, float] = {}

    @contextmanager
    def acquire(self, host: str) -> Iterator[None]:
        """Acquire a concurrency slot and pace the request for ``host``."""
        normalized_host = host.strip().lower().rstrip(".")
        self._semaphore.acquire()
        try:
            wait_seconds = self._reserve_slot(normalized_host)
            if wait_seconds > 0:
                self._sleeper(wait_seconds)
            yield
        finally:
            self._semaphore.release()

    def _reserve_slot(self, host: str) -> float:
        with self._lock:
            now = self._clock()
            earliest = now
            if self._next_global_time is not None and self._next_global_time > earliest:
                earliest = self._next_global_time
            host_next = self._next_host_time.get(host)
            if host_next is not None and host_next > earliest:
                earliest = host_next

            wait_seconds = max(0.0, earliest - now)
            scheduled = now + wait_seconds
            self._next_global_time = scheduled + self.config.global_min_interval_seconds
            self._next_host_time[host] = scheduled + self.config.min_interval_seconds
            return wait_seconds
