"""Tiny in-process sliding-window rate limiter for outbound API calls."""
import threading
import time
from collections import defaultdict, deque

_lock = threading.Lock()
_calls = defaultdict(deque)


def allow(name: str, max_calls: int, per_seconds: float = 60.0) -> bool:
    """Return True and record the call if under the limit, else False."""
    now = time.monotonic()
    with _lock:
        q = _calls[name]
        while q and now - q[0] > per_seconds:
            q.popleft()
        if len(q) >= max_calls:
            return False
        q.append(now)
        return True


def reset() -> None:  # used by tests
    with _lock:
        _calls.clear()
