"""Token-bucket rate limiter enforcing bounded request rates."""

import threading
import time


class RateLimiter:
    """Rate limiter enforcing maximum requests per second."""

    def __init__(self, requests_per_second: float = 1.0, enabled: bool = True) -> None:
        self.rate = max(0.1, requests_per_second)
        self.interval = 1.0 / self.rate
        self.enabled = enabled
        self._last_request_time: float = 0.0
        self._lock = threading.Lock()

    def acquire(self) -> None:
        """Block until the next request slot is available according to rate."""
        if not self.enabled:
            return

        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request_time
            if elapsed < self.interval:
                sleep_needed = self.interval - elapsed
                time.sleep(sleep_needed)
            self._last_request_time = time.monotonic()
