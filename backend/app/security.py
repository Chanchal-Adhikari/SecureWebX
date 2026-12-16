"""Password hashing, JWT handling and login throttling."""
from __future__ import annotations

import base64
import hashlib
import threading
import time
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from .config import settings


# --------------------------------------------------------------- passwords
def _prehash(password: str) -> bytes:
    # bcrypt only looks at the first 72 bytes; hashing first lets long
    # passphrases count fully and avoids NUL-byte edge cases.
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt(rounds=12)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(_prehash(password), password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


# A real hash to compare against when the e-mail is unknown, so that
# "unknown user" and "wrong password" take about the same time.
DUMMY_HASH = hash_password("not-a-real-password")


# --------------------------------------------------------------------- JWT
def create_access_token(user_id: int) -> tuple[str, int]:
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=settings.access_token_minutes)
    payload = {"sub": str(user_id), "iat": int(now.timestamp()), "exp": int(expires.timestamp())}
    token = jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)
    return token, settings.access_token_minutes * 60


def decode_access_token(token: str) -> int | None:
    """Return the user id, or None if the token is invalid/expired."""
    try:
        payload = jwt.decode(
            token, settings.secret_key,
            algorithms=[settings.jwt_algorithm],          # never trust the header's alg
            options={"require": ["exp", "sub"]},
        )
        return int(payload["sub"])
    except (jwt.PyJWTError, ValueError, KeyError):
        return None


# ------------------------------------------------------------- throttling
class LoginThrottle:
    """In-memory brute-force protection keyed by (client ip, email)."""

    def __init__(self, max_failures: int, window: int) -> None:
        self.max_failures = max_failures
        self.window = window
        self._failures: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: tuple[str, str], now: float) -> list[float]:
        recent = [t for t in self._failures.get(key, []) if now - t < self.window]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        return recent

    def retry_after(self, key: tuple[str, str]) -> int:
        """Seconds the caller must wait (0 = allowed)."""
        now = time.time()
        with self._lock:
            recent = self._prune(key, now)
            if len(recent) >= self.max_failures:
                return max(1, int(self.window - (now - recent[0])))
            return 0

    def record_failure(self, key: tuple[str, str]) -> None:
        with self._lock:
            self._failures.setdefault(key, []).append(time.time())

    def reset(self, key: tuple[str, str]) -> None:
        with self._lock:
            self._failures.pop(key, None)


login_throttle = LoginThrottle(settings.login_max_failures, settings.login_window_seconds)
