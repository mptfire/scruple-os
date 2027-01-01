"""Hardened Nostr NIP-98 challenge-response authentication and session management."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import deque
from typing import Any

from .crypto import is_hex_64, nostr_event_id, validate_rig_id, verify_schnorr

NIP98_KIND = 27235
_NONCE_RE = re.compile(r"^[a-zA-Z0-9_-]{16,128}$")


class ChallengeStore:
    """Thread-safe bounded single-use nonce store for NIP-98 login challenges."""

    def __init__(self, ttl_secs: int = 120, max_entries: int = 1024) -> None:
        self.ttl_secs = ttl_secs
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: dict[str, float] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, exp in self._entries.items() if exp <= now]
        for k in expired:
            del self._entries[k]
        while len(self._entries) >= self.max_entries:
            oldest = min(self._entries, key=self._entries.__getitem__)
            del self._entries[oldest]

    def issue(self, now: float | None = None) -> tuple[str, int]:
        ts = time.time() if now is None else now
        nonce = secrets.token_hex(32)
        with self._lock:
            self._prune_locked(ts)
            self._entries[nonce] = ts + self.ttl_secs
        return nonce, self.ttl_secs

    def exists_valid(self, nonce: str, now: float | None = None) -> bool:
        if not nonce:
            return False
        ts = time.time() if now is None else now
        with self._lock:
            exp = self._entries.get(nonce)
            if exp is None:
                return False
            if exp <= ts:
                del self._entries[nonce]
                return False
            return True

    def consume(self, nonce: str, now: float | None = None) -> bool:
        if not nonce:
            return False
        ts = time.time() if now is None else now
        with self._lock:
            exp = self._entries.pop(nonce, None)
            if exp is None or exp <= ts:
                return False
            return True


class SessionStore:
    """Thread-safe revocable opaque session token store."""

    def __init__(self, ttl_secs: int = 14400, max_sessions: int = 1024) -> None:
        self.ttl_secs = ttl_secs
        self.max_sessions = max_sessions
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[str, float]] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [tok for tok, (_pk, exp) in self._sessions.items() if exp <= now]
        for tok in expired:
            del self._sessions[tok]
        while len(self._sessions) >= self.max_sessions:
            oldest = min(self._sessions, key=lambda k: self._sessions[k][1])
            del self._sessions[oldest]

    def create(self, pubkey_hex: str, now: float | None = None) -> str:
        ts = time.time() if now is None else now
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._prune_locked(ts)
            self._sessions[token] = (pubkey_hex, ts + self.ttl_secs)
        return token

    def verify(
        self, token: str, allowed_pubkeys: set[str], now: float | None = None
    ) -> str | None:
        if not token:
            return None
        ts = time.time() if now is None else now
        with self._lock:
            item = self._sessions.get(token)
            if item is None:
                return None
            pubkey_hex, exp = item
            if exp <= ts or pubkey_hex not in allowed_pubkeys:
                del self._sessions[token]
                return None
            return pubkey_hex

    def revoke(self, token: str) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)


def _is_allowed_pubkey(pubkey: str, allowed_pubkeys: set[str]) -> bool:
    if not is_hex_64(pubkey):
        return False
    matched = False
    for candidate in allowed_pubkeys:
        if hmac.compare_digest(pubkey, candidate):
            matched = True
    return matched


def verify_nip98_login(
    header_value: str,
    raw_body: bytes,
    method: str,
    expected_url: str,
    allowed_pubkeys: set[str],
    challenge_store: ChallengeStore,
    max_age: int = 60,
    now: int | None = None,
) -> tuple[bool, str]:
    """Verify a NIP-98 kind-27235 login event bound to a single-use challenge."""
    if not header_value or not header_value.startswith("Nostr "):
        return False, "missing Nostr Authorization header"

    b64_part = header_value[len("Nostr ") :].strip()
    try:
        raw_ev = base64.b64decode(b64_part, validate=True)
        event = json.loads(raw_ev.decode("utf-8"))
    except Exception:
        return False, "malformed base64/json auth event"

    if not isinstance(event, dict):
        return False, "auth event must be a JSON object"
    if event.get("kind") != NIP98_KIND:
        return False, f"unexpected kind {event.get('kind')!r}"

    current_ts = int(time.time()) if now is None else int(now)
    created_at = event.get("created_at")
    if not isinstance(created_at, int) or isinstance(created_at, bool):
        return False, "invalid created_at"
    if abs(current_ts - created_at) > max_age:
        return False, "auth event outside timestamp window"

    raw_tags = event.get("tags")
    if not isinstance(raw_tags, list):
        return False, "tags missing"

    tags: dict[str, str] = {}
    for item in raw_tags:
        if isinstance(item, list) and len(item) >= 2 and isinstance(item[0], str):
            tags.setdefault(item[0], str(item[1]))

    if tags.get("u") != expected_url:
        return False, "u tag mismatch"
    if tags.get("method", "").upper() != method.upper():
        return False, "method tag mismatch"

    body_sha256 = hashlib.sha256(raw_body).hexdigest()
    if not hmac.compare_digest(tags.get("payload", "").lower(), body_sha256):
        return False, "payload hash mismatch"

    try:
        body_obj: Any = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return False, "invalid login JSON body"
    if not isinstance(body_obj, dict) or not isinstance(body_obj.get("challenge"), str):
        return False, "missing challenge in body"
    body_challenge = body_obj["challenge"]
    tag_challenge = tags.get("challenge", "")
    if not tag_challenge or not hmac.compare_digest(tag_challenge, body_challenge):
        return False, "challenge tag mismatch"

    if not challenge_store.exists_valid(body_challenge, now=float(current_ts)):
        return False, "unknown or expired challenge"

    pubkey = str(event.get("pubkey", "")).lower()
    if not _is_allowed_pubkey(pubkey, allowed_pubkeys):
        return False, "pubkey not allowed"

    computed_id = nostr_event_id(event)
    provided_id = event.get("id")
    if provided_id is not None and (
        not isinstance(provided_id, str)
        or not hmac.compare_digest(provided_id.lower(), computed_id)
    ):
        return False, "event id mismatch"

    sig = str(event.get("sig", ""))
    if not verify_schnorr(pubkey, bytes.fromhex(computed_id), sig):
        return False, "signature verification failed"

    if not challenge_store.consume(body_challenge, now=float(current_ts)):
        return False, "challenge already consumed"

    return True, pubkey


def build_session_cookie(
    token: str, cookie_path: str, max_age: int, behind_tls: bool, name: str = "scruple_sid"
) -> str:
    """Build hardened Set-Cookie header value."""
    safe_name = "scruple_priv" if name == "scruple_priv" else "scruple_sid"
    parts = [
        f"{safe_name}={token}",
        "HttpOnly",
        "SameSite=Strict",
        f"Path={cookie_path}",
        f"Max-Age={max_age}",
    ]
    if behind_tls:
        parts.append("Secure")
    return "; ".join(parts)


def build_clear_cookie(cookie_path: str, behind_tls: bool, name: str = "scruple_sid") -> str:
    """Build Set-Cookie header that clears the session cookie."""
    safe_name = "scruple_priv" if name == "scruple_priv" else "scruple_sid"
    parts = [
        f"{safe_name}=",
        "HttpOnly",
        "SameSite=Strict",
        f"Path={cookie_path}",
        "Max-Age=0",
    ]
    if behind_tls:
        parts.append("Secure")
    return "; ".join(parts)


class RateLimiter:
    """Thread-safe bounded sliding-window rate limiter keyed by client IP."""

    def __init__(
        self, max_requests: int, window_secs: int = 60, max_keys: int = 4096
    ) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_secs = max(1, int(window_secs))
        self.max_keys = max(16, int(max_keys))
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        ts = time.time() if now is None else now
        cutoff = ts - self.window_secs
        norm_key = key or "unknown"
        with self._lock:
            dq = self._buckets.get(norm_key)
            if dq is None:
                if len(self._buckets) >= self.max_keys:
                    # Prune empty/expired buckets first, then evict oldest activity
                    stale_keys = [
                        k
                        for k, q in self._buckets.items()
                        if not q or q[-1] <= cutoff
                    ]
                    for k in stale_keys:
                        del self._buckets[k]
                    while len(self._buckets) >= self.max_keys:
                        oldest_k = min(
                            self._buckets,
                            key=lambda k: self._buckets[k][-1] if self._buckets[k] else 0.0,
                        )
                        del self._buckets[oldest_k]
                dq = deque()
                self._buckets[norm_key] = dq

            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= self.max_requests:
                retry_after = max(1, int((dq[0] + self.window_secs) - ts) + 1)
                return False, retry_after

            dq.append(ts)
            return True, 0


class IngestReplayCache:
    """Thread-safe bounded replay cache for signed per-rig ingest requests."""

    def __init__(self, ttl_secs: int = 120, max_entries: int = 4096) -> None:
        self.ttl_secs = max(10, int(ttl_secs))
        self.max_entries = max(32, int(max_entries))
        self._lock = threading.Lock()
        self._seen: dict[tuple[str, str], float] = {}

    def check_and_record(
        self, rig_id: str, nonce: str, now: float | None = None
    ) -> bool:
        ts = time.time() if now is None else now
        key = (rig_id, nonce)
        with self._lock:
            expired = [k for k, exp in self._seen.items() if exp <= ts]
            for k in expired:
                del self._seen[k]
            if key in self._seen:
                return False
            while len(self._seen) >= self.max_entries:
                oldest = min(self._seen, key=self._seen.__getitem__)
                del self._seen[oldest]
            self._seen[key] = ts + self.ttl_secs
            return True


def sign_ingest_payload(
    rig_id: str, timestamp: int, nonce: str, raw_body: bytes, token: str
) -> str:
    """Compute HMAC-SHA256 signature for an ingest request."""
    body_sha256 = hashlib.sha256(raw_body).hexdigest()
    msg = f"{rig_id}\n{int(timestamp)}\n{nonce}\n{body_sha256}".encode("utf-8")
    return hmac.new(token.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_ingest_request(
    rig_id: str,
    ts_header: str,
    nonce: str,
    sig_header: str,
    raw_body: bytes,
    rig_tokens: dict[str, str],
    replay_cache: IngestReplayCache,
    max_skew_secs: int = 60,
    now: int | None = None,
) -> tuple[bool, str]:
    """Verify per-rig HMAC signature, timestamp window, and single-use nonce."""
    try:
        clean_rig = validate_rig_id(rig_id)
    except ValueError:
        return False, "invalid rig_id"

    token = rig_tokens.get(clean_rig)
    if not token:
        return False, "unknown rig"

    try:
        ts = int(ts_header.strip())
    except (ValueError, AttributeError):
        return False, "invalid timestamp header"

    current_ts = int(time.time()) if now is None else int(now)
    if abs(current_ts - ts) > max_skew_secs:
        return False, "timestamp outside skew window"

    clean_nonce = (nonce or "").strip()
    if not _NONCE_RE.match(clean_nonce):
        return False, "invalid nonce format"

    clean_sig = (sig_header or "").strip().lower()
    if len(clean_sig) != 64 or not all(c in "0123456789abcdef" for c in clean_sig):
        return False, "invalid signature format"

    expected = sign_ingest_payload(clean_rig, ts, clean_nonce, raw_body, token)
    if not hmac.compare_digest(expected, clean_sig):
        return False, "hmac mismatch"

    if not replay_cache.check_and_record(clean_rig, clean_nonce, now=float(current_ts)):
        return False, "replayed ingest nonce"

    return True, clean_rig

