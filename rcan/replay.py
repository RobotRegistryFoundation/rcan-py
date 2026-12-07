"""
rcan.replay — Replay Attack Prevention (GAP-03).

Implements a sliding-window seen-set for msg_id values, rejecting duplicate
or stale messages. Applied BEFORE signature verification to prevent
replay-storm DoS attacks.

Spec: §8.3 — Replay Attack Prevention
"""

from __future__ import annotations

import logging
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from rcan.exceptions import ReplayAttackError
from rcan.federation import STOP_VERBS

if TYPE_CHECKING:
    from rcan.message import RCANMessage

logger = logging.getLogger(__name__)

# Safety message type code (SAFETY = 6 per canonical table)
_SAFETY_MESSAGE_TYPE = 6

# Maximum replay window for safety messages (§8.3)
_SAFETY_MAX_WINDOW_S = 10

# Default replay window
_DEFAULT_WINDOW_S = 30

# Default max cache size
_DEFAULT_MAX_SIZE = 10_000


def _parse_timestamp(timestamp: str | float | int) -> float:
    """Parse Unix epoch seconds (float/int/numeric str) or ISO-8601 string."""
    if isinstance(timestamp, bool):
        raise TypeError("Boolean is not a valid timestamp")
    if isinstance(timestamp, (int, float)):
        return float(timestamp)
    if isinstance(timestamp, str):
        s = timestamp.strip()
        try:
            return float(s)
        except ValueError:
            pass
        # ISO-8601 fallback (e.g. "2026-03-16T12:00:00Z" or with offset)
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    raise TypeError(f"Unsupported timestamp type: {type(timestamp).__name__}")


@dataclass
class _CacheEntry:
    """Entry stored in the replay cache."""

    msg_id: str
    recorded_at: float  # monotonic time when first seen


class ReplayCache:
    """Sliding-window seen-set for msg_id values.

    Rejects messages where:
    - The ``timestamp`` is older than ``window_s`` seconds, OR
    - The ``msg_id`` has already been seen within its effective window.

    Safety messages enforce a max 10-second window regardless of config.
    Each recorded entry tracks its own expiration time so a safety message
    (10s window) never prematurely evicts non-safety entries (30s window).

    Args:
        window_s:  Replay window in seconds (default 30; range 5–300).
        max_size:  Maximum number of entries to keep (default 10 000).
                   When full, the oldest entries are evicted.
    """

    def __init__(
        self, window_s: int = _DEFAULT_WINDOW_S, max_size: int = _DEFAULT_MAX_SIZE
    ) -> None:
        self.window_s = max(5, min(300, window_s))
        self.max_size = max(1, max_size)
        # msg_id -> monotonic expiry time (recorded_at + entry_window)
        self._seen: dict[str, float] = {}
        # ordered insertion deque for O(1) overflow eviction
        self._order: deque[str] = deque()

    def _effective_window(self, is_safety: bool = False) -> int:
        """Return the effective window, capped at 10s for safety messages."""
        if is_safety:
            return min(self.window_s, _SAFETY_MAX_WINDOW_S)
        return self.window_s

    def _evict_expired(self, now: float) -> None:
        """Remove entries whose own expiry time has passed."""
        while self._order:
            oldest_id = self._order[0]
            exp = self._seen.get(oldest_id)
            if exp is None:
                self._order.popleft()
                continue
            if exp <= now:
                self._order.popleft()
                self._seen.pop(oldest_id, None)
            else:
                # Entries with shorter windows (safety=10s) might expire earlier
                # than older non-safety entries; clean any expired entries in _seen.
                break
        expired = [mid for mid, exp in self._seen.items() if exp <= now]
        for mid in expired:
            self._seen.pop(mid, None)

    def _evict_overflow(self) -> None:
        """Evict oldest live entries if cache is over capacity."""
        while len(self._seen) > self.max_size and self._order:
            old_id = self._order.popleft()
            self._seen.pop(old_id, None)
        while len(self._order) > self.max_size and self._order[0] not in self._seen:
            self._order.popleft()

    def check_and_record(
        self,
        msg_id: str,
        timestamp: str | float,
        is_safety: bool = False,
    ) -> tuple[bool, str]:
        """Check whether a message is allowed and record it if so.

        Checks:
        1. ``timestamp`` is within the replay window (not stale).
        2. ``msg_id`` has not been seen before within its window.

        If both checks pass, the msg_id is recorded and the message is allowed.

        Args:
            msg_id:    Unique message identifier.
            timestamp: Unix timestamp of the message (float or ISO-8601 string).
            is_safety: True for safety-class messages (window capped to 10s).

        Returns:
            ``(allowed: bool, reason: str)`` — reason is empty if allowed.
        """
        now = time.time()
        mono_now = time.monotonic()
        window = self._effective_window(is_safety)

        # Parse timestamp (float/int or ISO-8601 string)
        try:
            ts = _parse_timestamp(timestamp)
        except (ValueError, TypeError):
            return False, f"Cannot parse timestamp: {timestamp!r}"

        # Check staleness
        age = now - ts
        if age > window:
            logger.warning(
                "Replay rejected: msg_id=%s timestamp=%s age=%.1fs window=%ds",
                msg_id,
                timestamp,
                age,
                window,
            )
            return False, f"Message timestamp is {age:.1f}s old (window={window}s)"

        # Also reject future messages (generous 5s tolerance for clock skew)
        if ts > now + 5:
            return False, f"Message timestamp is in the future: {ts!r}"

        # Evict only entries whose own expiry time has passed
        self._evict_expired(mono_now)

        # Check for duplicate
        if msg_id in self._seen:
            logger.warning("Replay rejected: duplicate msg_id=%s", msg_id)
            return False, f"Duplicate msg_id: {msg_id!r}"

        # Record with per-entry expiry so safety messages don't flush normal entries
        self._seen[msg_id] = mono_now + window
        self._order.append(msg_id)
        self._evict_overflow()

        return True, ""


def validate_replay(
    message: "RCANMessage",
    cache: ReplayCache,
) -> tuple[bool, str]:
    """Validate a message against the replay cache.

    This should be called BEFORE signature verification.

    ESTOP messages (safety_event == ESTOP or is_safety_message context) are
    never blocked when their timestamp is fresh — only stale/duplicate ESTOPs
    are rejected. This preserves the P66 ESTOP invariant.

    Args:
        message: The :class:`~rcan.message.RCANMessage` to validate.
        cache:   The :class:`ReplayCache` for this receiver.

    Returns:
        ``(allowed: bool, reason: str)``
    """
    msg_type = getattr(message, "type", None)
    cmd_upper = message.cmd.upper() if getattr(message, "cmd", None) else ""
    is_safety = (
        msg_type == _SAFETY_MESSAGE_TYPE
        or cmd_upper in STOP_VERBS
        or message.qos >= 1
    )

    return cache.check_and_record(
        msg_id=message.msg_id,
        timestamp=message.timestamp,
        is_safety=is_safety,
    )


__all__ = ["ReplayCache", "validate_replay", "ReplayAttackError"]
