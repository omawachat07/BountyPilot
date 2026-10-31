"""Request budget tracking and quota enforcement."""

import threading

from bountypilot.core.exceptions import RequestBudgetExceededError


class RequestBudget:
    """Thread-safe request budget manager."""

    def __init__(self, max_requests: int = 100) -> None:
        self.max_requests = max(1, max_requests)
        self.requests_made = 0
        self._lock = threading.Lock()

    def consume(self, count: int = 1) -> None:
        """Consume request budget or raise RequestBudgetExceededError."""
        with self._lock:
            if self.requests_made + count > self.max_requests:
                raise RequestBudgetExceededError(
                    f"Assessment request budget of {self.max_requests} requests exceeded "
                    f"(attempted {self.requests_made + count}). Network activity halted."
                )
            self.requests_made += count

    @property
    def remaining(self) -> int:
        """Return remaining requests in budget."""
        with self._lock:
            return max(0, self.max_requests - self.requests_made)

    @property
    def is_exhausted(self) -> bool:
        """Return True if budget is fully spent."""
        with self._lock:
            return self.requests_made >= self.max_requests
