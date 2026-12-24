import hmac
import os
import time
from collections import defaultdict, deque
from typing import Dict, Deque

MAX_ATTEMPTS = 5
WINDOW_SECONDS = 300
LOCKOUT_SECONDS = 900

_attempts: Dict[str, Deque[float]] = defaultdict(deque)
_lockouts: Dict[str, float] = {}
_audit_log: Deque[dict] = deque(maxlen=200)


def _record_audit(actor: str, action: str, outcome: str) -> None:
    _audit_log.append({
        "ts": int(time.time()),
        "actor": actor,
        "action": action,
        "outcome": outcome,
    })


def verify_gate_password(actor: str, password: str) -> tuple[bool, str]:
    now = time.time()
    actor_key = (actor or "anonymous").strip().lower()

    lock_until = _lockouts.get(actor_key, 0.0)
    if now < lock_until:
        _record_audit(actor_key, "gate_unlock", "locked")
        return False, "Too many failed attempts. Try again later."

    expected = os.getenv("SAVANNAH_GATE_PASSWORD", "")
    if not expected:
        _record_audit(actor_key, "gate_unlock", "misconfigured")
        return False, "Gate password is not configured."

    bucket = _attempts[actor_key]
    while bucket and now - bucket[0] > WINDOW_SECONDS:
        bucket.popleft()

    if hmac.compare_digest(password or "", expected):
        bucket.clear()
        _record_audit(actor_key, "gate_unlock", "success")
        return True, "Unlocked"

    bucket.append(now)
    if len(bucket) >= MAX_ATTEMPTS:
        _lockouts[actor_key] = now + LOCKOUT_SECONDS
        bucket.clear()
        _record_audit(actor_key, "gate_unlock", "locked_out")
        return False, "Account gate temporarily locked."

    _record_audit(actor_key, "gate_unlock", "failed")
    return False, "Invalid password."


def recent_audit_events(limit: int = 25) -> list[dict]:
    items = list(_audit_log)
    return items[-max(1, min(limit, 200)):]
