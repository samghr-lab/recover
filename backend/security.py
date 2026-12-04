"""Password hashing, session tokens and a small in-memory rate limiter (stdlib only)."""
import hashlib
import hmac
import os
import secrets
import threading
import time
from collections import deque

_N, _R, _P = 2 ** 14, 8, 1
MAX_PASSWORD_LEN = 256


def hash_password(password):
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P,
                        dklen=32, maxmem=64 * 1024 * 1024)
    return "scrypt$%d$%d$%d$%s$%s" % (_N, _R, _P, salt.hex(), dk.hex())


def verify_password(password, stored):
    try:
        if len(password) > MAX_PASSWORD_LEN:
            return False
        scheme, n, r, p, salt_hex, hash_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
                            n=int(n), r=int(r), p=int(p), dklen=32,
                            maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


# Used to spend the same time when the account does not exist (no user enumeration by timing).
DUMMY_HASH = hash_password("not-a-real-password")


def new_token():
    return secrets.token_urlsafe(32)


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class RateLimiter(object):
    """Sliding window. Single process only (fine for one uvicorn worker)."""

    def __init__(self):
        self._hits = {}
        self._lock = threading.Lock()

    def hit(self, key, limit, window_seconds):
        now = time.time()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= now - window_seconds:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self._hits) > 5000:  # crude cleanup
                for k in [k for k, v in self._hits.items() if not v]:
                    del self._hits[k]
            return True


# ---- temporary passwords (generated on the SERVER, shown once, never stored) ----
_LOWER, _UPPER, _DIGIT, _SYMBOL = "abcdefghijkmnopqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", "!#$%&*+-=?@"


def generate_temp_password(length=16):
    """CSPRNG password with all four character classes (satisfies a typical AD complexity rule).
    Ambiguous characters (l, I, O, 0, 1) are left out so it can be read out over the phone."""
    if length < 12:
        raise ValueError("temporary passwords must be at least 12 characters")
    classes = [_LOWER, _UPPER, _DIGIT, _SYMBOL]
    pool = "".join(classes)
    chars = [secrets.choice(c) for c in classes] + [secrets.choice(pool) for _ in range(length - len(classes))]
    for i in range(len(chars) - 1, 0, -1):  # Fisher-Yates shuffle with the CSPRNG
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)
