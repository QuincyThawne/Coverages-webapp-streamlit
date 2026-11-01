"""Client-side rate limiting.

The VirusTotal free tier allows 4 lookups/minute and AbuseIPDB 1000 checks/day.
Pacing requests locally is cheaper than discovering the limit via HTTP 429.
"""

import threading
import time


class RateLimiter:
    """Allow at most `per_minute` calls per rolling 60s window.

    per_minute=0 disables limiting (paid keys). Thread-safe so a single
    limiter can be shared by concurrent workers.
    """

    def __init__(self, per_minute):
        self.per_minute = per_minute
        self._calls = []
        self._lock = threading.Lock()

    def wait(self):
        """Block until another call is permitted. Returns seconds slept."""
        if not self.per_minute:
            return 0.0
        with self._lock:
            now = time.monotonic()
            self._calls = [t for t in self._calls if now - t < 60]
            if len(self._calls) < self.per_minute:
                self._calls.append(now)
                return 0.0
            sleep_for = 60 - (now - self._calls[0]) + 0.1
        time.sleep(max(sleep_for, 0))
        return self.wait() + max(sleep_for, 0)
