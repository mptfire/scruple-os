"""Server-side cached chain overview board snapshot with node cross-check.

Fetches a public chain snapshot over HTTPS on the server only (never from the
browser, so CSP connect-src 'self' is preserved), caches atomically on disk and
in memory, and cross-checks height/hash/mempool against our own node record.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

UPSTREAM_URL = "https://scruple.hashboards.com/api/snapshot"
CACHE_FILENAME = "chain-board.json"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
REFRESH_TTL_SECS = 25.0
RETRY_BACKOFF_SECS = 10.0
FETCH_TIMEOUT_SECS = 8.0
USER_AGENT = "Mozilla/5.0 (compatible; ScrupleOS-chain-board)"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        raise urllib.error.HTTPError(req.full_url, code, "Redirect blocked", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant refused: {value}")


def validate_snapshot(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("snapshot is not a JSON object")
    chain = data.get("chain")
    params = data.get("params")
    if not isinstance(chain, dict) or not isinstance(params, dict):
        raise ValueError("snapshot missing chain/params")
    if not isinstance(chain.get("height"), int) or chain["height"] < 0:
        raise ValueError("invalid chain.height")
    if not isinstance(chain.get("tip_hash"), str) or not chain["tip_hash"]:
        raise ValueError("invalid chain.tip_hash")
    blocks = data.get("blocks")
    if not isinstance(blocks, list) or not blocks:
        raise ValueError("snapshot blocks missing or empty")
    if not isinstance(data.get("mempool"), dict) or not isinstance(data.get("node"), dict):
        raise ValueError("snapshot mempool/node missing")
    return data


def fetch_upstream(url: str = UPSTREAM_URL, timeout: float = FETCH_TIMEOUT_SECS) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        method="GET",
    )
    with _OPENER.open(req, timeout=timeout) as resp:
        status = getattr(resp, "status", 200)
        if not (200 <= int(status) < 300):
            raise ValueError(f"upstream HTTP {status}")
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("upstream response too large")
    data = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    return validate_snapshot(data)


class ChainBoardCache:
    """Cached snapshot provider with TTL, backoff, disk persistence and node cross-check."""

    def __init__(
        self,
        log_dir: Path,
        fetcher: Callable[[], dict[str, Any]] | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.cache_path = Path(log_dir).parent / CACHE_FILENAME
        self.fetcher = fetcher or (lambda: fetch_upstream())
        self._now = now_fn or time.time
        self._lock = threading.Lock()
        self._mem: dict[str, Any] | None = None
        self._fetched_at: float = 0.0
        self._last_attempt: float = 0.0
        self._last_error: str | None = None

    def _load_disk(self) -> None:
        try:
            if self.cache_path.is_file():
                data = json.loads(self.cache_path.read_text(encoding="utf-8"))
                validate_snapshot(data)
                self._mem = data
                self._fetched_at = self.cache_path.stat().st_mtime
        except (OSError, ValueError, json.JSONDecodeError):
            pass

    def _store(self, data: dict[str, Any], now: float) -> None:
        self._mem = data
        self._fetched_at = now
        tmp = self.cache_path.with_name(f"{self.cache_path.name}.{os.getpid()}.tmp")
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
            os.replace(tmp, self.cache_path)
        except OSError:
            pass
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass

    def get(self, rig_node: dict[str, Any] | None = None) -> dict[str, Any]:
        now = self._now()
        with self._lock:
            if self._mem is None:
                self._load_disk()
            age = (now - self._fetched_at) if self._fetched_at else None
            need_refresh = (self._mem is None) or (age is not None and age >= REFRESH_TTL_SECS)
            if need_refresh and (now - self._last_attempt) >= RETRY_BACKOFF_SECS:
                self._last_attempt = now
                try:
                    data = self.fetcher()
                    validate_snapshot(data)
                    self._store(data, now)
                    self._last_error = None
                    age = 0.0
                except Exception as exc:
                    self._last_error = str(exc)[:160] or exc.__class__.__name__

        crosscheck = self._crosscheck(self._mem, rig_node)
        return {
            "ok": True,
            "source": "upstream snapshot",
            "has_snapshot": self._mem is not None,
            "fetched_at": self._fetched_at or None,
            "cache_age_secs": round(max(0.0, now - self._fetched_at), 1) if self._fetched_at else None,
            "stale_cache": bool(self._last_error and self._mem is not None),
            "error": self._last_error if self._mem is None else None,
            "node_crosscheck": crosscheck,
            "snapshot": self._mem,
        }

    @staticmethod
    def _crosscheck(snap: dict[str, Any] | None, rig: dict[str, Any] | None) -> dict[str, Any] | None:
        if not snap or not rig:
            return None
        rnode = rig.get("node") or {}
        rheight = rnode.get("height")
        if rheight is None or not rnode.get("ok", True):
            return None
        c = snap.get("chain") or {}
        m = snap.get("mempool") or {}
        uheight = c.get("height")
        same_height = (rheight == uheight)
        tip_match = (rnode.get("tip_hash") == c.get("tip_hash")) if (same_height and rnode.get("tip_hash")) else None
        rm = rnode.get("mempool")
        mp_count = m.get("count")
        mp_match = (int(rm) == int(mp_count)) if (rm is not None and mp_count is not None) else None
        return {
            "rig_height": rheight,
            "upstream_height": uheight,
            "height_diff": (uheight - rheight) if (uheight is not None) else None,
            "same_height": same_height,
            "tip_hash_match": tip_match,
            "mempool_match": mp_match,
            "rig_collected_at": rig.get("collected_at"),
        }
