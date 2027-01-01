"""At-rest encryption for ScrupleOS telemetry logs (stdlib only).

Line format:  ``ENC1 <b64 nonce> <b64 ciphertext> <b64 tag>``

- Keystream: HMAC-SHA256(key, nonce || counter) XOR (CTR-like)
- Integrity: HMAC-SHA256(key, "enc1" || nonce || ciphertext)  (encrypt-then-MAC)
- Key: 32 random bytes, base64 text in ``<log_dir>/../logkey`` (0600).

If no key file exists next to the log dir (e.g. the collector's local log dir
on GEM12), writers keep writing plaintext JSON lines and readers accept both
plaintext (legacy) and ENC1 lines transparently.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path

PREFIX = "ENC1 "
KEY_FILENAME = "logkey"

_RUNTIME_KEY: bytes | None = None
_RUNTIME_KEY_TS: float | None = None


def key_path_for(log_dir: Path) -> Path:
    return Path(log_dir).parent / KEY_FILENAME


def set_runtime_key_from_b64(raw: str) -> bool:
    """Install an in-memory log key (delivered by an authenticated ingest push).

    The key is never written to disk by the server. Returns True on success.
    """
    global _RUNTIME_KEY, _RUNTIME_KEY_TS
    try:
        key = base64.b64decode((raw or "").strip())
    except Exception:
        return False
    if len(key) < 16:
        return False
    _RUNTIME_KEY = key
    _RUNTIME_KEY_TS = time.time()
    return True


def runtime_key_info() -> dict:
    """Status of the in-memory log key for the dashboard indicator."""
    if _RUNTIME_KEY is None:
        return {"present": False, "delivered_at": None}
    ts = _RUNTIME_KEY_TS
    return {
        "present": True,
        "delivered_at": (
            datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if ts is not None
            else None
        ),
    }


def runtime_key() -> bytes | None:
    return _RUNTIME_KEY


def load_key(log_dir: Path) -> bytes | None:
    """Return the 32-byte log key for ``log_dir`` or None if absent/invalid."""
    p = key_path_for(log_dir)
    try:
        raw = p.read_text(encoding="utf-8").strip()
    except OSError:
        raw = ""
    if raw:
        try:
            key = base64.b64decode(raw)
            if len(key) >= 16:
                return key
        except Exception:
            pass
    # no key file on disk -> use the in-memory key delivered via ingest
    return _RUNTIME_KEY


def generate_key_b64() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        counter += 1
    return bytes(out[:length])


def encrypt_line(line: str, key: bytes) -> str:
    """Encrypt one JSON line (without newline) -> ENC1 line."""
    pt = line.encode("utf-8")
    nonce = secrets.token_bytes(16)
    ks = _keystream(key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, ks))
    tag = hmac.new(key, b"enc1" + nonce + ct, hashlib.sha256).digest()
    return (
        PREFIX
        + base64.b64encode(nonce).decode("ascii")
        + " "
        + base64.b64encode(ct).decode("ascii")
        + " "
        + base64.b64encode(tag).decode("ascii")
    )


def is_encrypted(line: str) -> bool:
    return line.startswith(PREFIX)


def decrypt_line(line: str, key: bytes | None) -> str:
    """Decrypt an ENC1 line; plaintext (legacy) lines are returned unchanged."""
    s = line.strip()
    if not s.startswith(PREFIX):
        return s
    if key is None:
        raise ValueError("encrypted log line but no log key available")
    parts = s[len(PREFIX):].split(" ")
    if len(parts) != 3:
        raise ValueError("malformed encrypted log line")
    nonce = base64.b64decode(parts[0])
    ct = base64.b64decode(parts[1])
    tag = base64.b64decode(parts[2])
    expect = hmac.new(key, b"enc1" + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expect, tag):
        raise ValueError("encrypted log line failed authentication")
    ks = _keystream(key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, ks)).decode("utf-8")
