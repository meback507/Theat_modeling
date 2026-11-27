"""RFC 9562 UUIDv7 generator for time-ordered primary keys.

Requirements: FR-M-1.
"""

from __future__ import annotations

import os
import threading
import time
import uuid

_LOCK = threading.Lock()
_LAST_MS = 0
_SEQ = 0


def uuid7() -> uuid.UUID:
    """Generate a monotonic RFC 9562 UUIDv7 identifier."""
    global _LAST_MS, _SEQ
    with _LOCK:
        now_ms = time.time_ns() // 1_000_000
        if now_ms > _LAST_MS:
            _LAST_MS = now_ms
            _SEQ = int.from_bytes(os.urandom(2), "big") & 0x0FFF
        else:
            _SEQ = (_SEQ + 1) & 0x0FFF
            if _SEQ == 0:
                _LAST_MS += 1
            now_ms = _LAST_MS
        seq = _SEQ

    rand_b = int.from_bytes(os.urandom(8), "big") & 0x3FFFFFFFFFFFFFFF
    value = (
        ((now_ms & 0xFFFFFFFFFFFF) << 80)
        | (0x7 << 76)
        | ((seq & 0x0FFF) << 64)
        | (0x2 << 62)
        | rand_b
    )
    return uuid.UUID(int=value)
