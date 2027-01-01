"""HTTP server for ScrupleOS dashboard and API."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
from datetime import datetime
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from . import __version__
from .auth import (
    NIP98_KIND,
    ChallengeStore,
    IngestReplayCache,
    RateLimiter,
    SessionStore,
    build_clear_cookie,
    build_session_cookie,
    verify_ingest_request,
    verify_nip98_login,
)
from . import logcrypt
from .chainboard import ChainBoardCache, fetch_upstream
from .collector import append_jsonl, collect_once
from .config import (
    Config,
    collector_target_from_config,
    load_ingest_tokens_file,
    update_toml_settings,
    validate_ingest_tokens,
    validate_upstream_url,
)
from .crypto import is_valid_scruple_address, mask_address, validate_rig_id
from .metrics import render_prometheus_metrics
from .richlist import RichListCache, fetch_upstream_richlist
from .skyline import SkylineCache
from .versus import compute_versus
from .storage import (
    fleet_snapshot,
    health_summary,
    latest_record,
    load_history,
    parse_hours_param,
    prune_old_logs,
    rig_latest,
    scrub_record_for_vps,
    wallet_summary,
)

MAX_AUTH_BODY_BYTES = 8192
_ASSET_NAME_RE = re.compile(r"^[a-z0-9._-]+$")
_ASSET_MIME = {
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}

def _build_csp(config: Config) -> str:
    connect_parts = ["'self'"]
    if config.nip46_enabled:
        connect_parts.append("wss:")
        ws_origins: list[str] = []
        for relay in config.nip46_relays:
            if relay.startswith("ws://"):
                parsed = urlparse(relay)
                if parsed.netloc:
                    origin = f"ws://{parsed.netloc}"
                    if origin not in ws_origins:
                        ws_origins.append(origin)
        connect_parts.extend(ws_origins)
    return (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        f"connect-src {' '.join(connect_parts)}; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "form-action 'self'"
    )


def _load_static_file(name: str) -> bytes:
    static_path = Path(__file__).resolve().parent / "static" / name
    return static_path.read_bytes()


class ScrupleOSHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer holding isolated per-instance runtime state."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        config: Config,
        config_path: Path | None = None,
    ) -> None:
        self.config = config
        self.config_path = config_path
        self.start_time = time.time()
        self.csp_header = _build_csp(config)
        self.challenges = ChallengeStore(ttl_secs=config.challenge_ttl_secs)
        self.sessions = SessionStore(ttl_secs=config.session_ttl_secs)
        self._history_cache: dict[tuple[float, str | None], tuple[float, dict]] = {}
        self.auth_limiter = RateLimiter(
            max_requests=config.auth_rate_limit_per_min, window_secs=60
        )
        self.ingest_limiter = RateLimiter(
            max_requests=config.ingest_rate_limit_per_min, window_secs=60
        )
        self.settings_limiter = RateLimiter(max_requests=20, window_secs=60)
        self.refresh_limiter = RateLimiter(max_requests=6, window_secs=60)
        self._refresh_lock = threading.Lock()
        self.chain_board = ChainBoardCache(
            config.log_dir, fetcher=lambda: fetch_upstream(url=config.chain_board_url)
        )
        self.rich_list = RichListCache(
            config.log_dir, fetcher=lambda: fetch_upstream_richlist(url=config.richlist_url)
        )
        self.skyline = SkylineCache(config.log_dir)
        self.skyline_js = _load_static_file("skyline.js")
        self.field_js = _load_static_file("field.js")
        self.wallets_js = _load_static_file("wallets.js")
        self.private_sessions = SessionStore(ttl_secs=7200)
        self.private_limiter = RateLimiter(max_requests=8, window_secs=60)
        self.private_store_lock = threading.Lock()
        self._private_snap: dict[str, Any] | None = None
        self._private_snap_ts: float = 0.0
        # D6: RAM-only per-rig unmasked watch snapshot (empty unless vps_unmask_addresses=true)
        self._vps_unmask_lock = threading.Lock()
        self._vps_unmask_by_rig: dict[str, dict[str, Any]] = {}
        self._ingest_tokens_lock = threading.Lock()
        self._ingest_tokens_key: tuple[int, int, int] | None = None
        self._ingest_tokens_cached: dict[str, str] = {}
        self._versus_cache: dict[str, tuple[float, dict]] = {}
        self._versus_lock = threading.Lock()
        self.ingest_replay = IngestReplayCache(
            ttl_secs=max(120, config.ingest_max_skew_secs * 2)
        )
        raw_html = _load_static_file("index.html")
        self.app_js = _load_static_file("app.js")
        self.chain_js = _load_static_file("chain.js")
        self.richlist_js = _load_static_file("richlist.js")
        self.brand_css = _load_static_file("brand.css")
        css_ver = hashlib.sha256(self.brand_css).hexdigest()[:10]
        self.page_html = raw_html.replace(
            b'href="static/brand.css"',
            f'href="static/brand.css?v={css_ver}"'.encode("ascii"),
        )
        self.manifest_json = _load_static_file("site.webmanifest")
        self.static_assets_dir = (
            Path(__file__).resolve().parent / "static" / "assets"
        ).resolve()
        nip46_path = Path(__file__).resolve().parent / "static" / "nip46.bundle.js"
        self.nip46_bundle_js = (
            nip46_path.read_bytes() if (config.nip46_enabled and nip46_path.exists()) else b""
        )
        if config.ingest_enabled and not self.effective_ingest_tokens():
            sys.stderr.write(
                "scruple-os: ingest disabled: no rig tokens configured "
                "(run: scruple-os token add <rig-id>)\n"
            )
            sys.stderr.flush()
        super().__init__(server_address, ScrupleOSHandler)

    def effective_ingest_tokens(self) -> dict[str, str]:
        """Merge static tokens with the on-disk tokens file, hot-reloading on stat change."""
        cfg = self.config
        static = dict(getattr(cfg, "ingest_static_rig_tokens", None) or cfg.ingest_rig_tokens or {})
        ft: dict[str, str] = {}
        if cfg.ingest_tokens_file is not None:
            try:
                st = cfg.ingest_tokens_file.stat()
                key: tuple[int, int, int] | None = (st.st_mtime_ns, st.st_size, st.st_ino)
            except OSError:
                key = None
            with self._ingest_tokens_lock:
                if key is None:
                    self._ingest_tokens_cached = {}
                    self._ingest_tokens_key = None
                    ft = {}
                elif key != self._ingest_tokens_key:
                    try:
                        loaded = validate_ingest_tokens(load_ingest_tokens_file(cfg.ingest_tokens_file))
                        self._ingest_tokens_cached = loaded
                        self._ingest_tokens_key = key
                    except Exception as exc:
                        sys.stderr.write(f"scruple-os: ingest tokens file reload error: {exc}\n")
                        sys.stderr.flush()
                    ft = dict(self._ingest_tokens_cached)
                else:
                    ft = dict(self._ingest_tokens_cached)
        merged = dict(ft)
        merged.update(static)
        return merged

    def vps_unmask_capture(self, rig_id: str, record: dict[str, Any]) -> None:
        """Capture per_address into the RAM-only sidecar before scrubbing (gated on flag + payload)."""
        cfg = self.config
        if not (cfg.deploy_target == "vps" and cfg.vps_unmask_addresses):
            return
        wo = record.get("watch_only") if isinstance(record, dict) else None
        if not isinstance(wo, dict):
            return
        per = wo.get("per_address")
        addrs = wo.get("addresses")
        if not per and not addrs:
            return
        entry = {
            "per_address": per if isinstance(per, list) else [],
            "addresses": addrs if isinstance(addrs, list) else [],
            "ts": time.time(),
        }
        with self._vps_unmask_lock:
            self._vps_unmask_by_rig[rig_id] = entry
            if len(self._vps_unmask_by_rig) > 16:
                oldest = sorted(self._vps_unmask_by_rig.items(), key=lambda kv: kv[1].get("ts", 0))
                for k, _ in oldest[: len(self._vps_unmask_by_rig) - 16]:
                    self._vps_unmask_by_rig.pop(k, None)

    def vps_unmask_for(self, rig_id: str | None = None) -> dict[str, Any] | None:
        if not self.config.vps_unmask_addresses:
            return None
        with self._vps_unmask_lock:
            if rig_id and rig_id in self._vps_unmask_by_rig:
                return dict(self._vps_unmask_by_rig[rig_id])
            if not self._vps_unmask_by_rig:
                return None
            return dict(max(self._vps_unmask_by_rig.values(), key=lambda v: v.get("ts", 0)))


class ScrupleOSHandler(BaseHTTPRequestHandler):
    """HTTP request handler for ScrupleOS."""

    server_version = f"ScrupleOS/{__version__}"
    timeout = 15
    server: ScrupleOSHTTPServer

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _strip_base_path(self, raw_path: str) -> str:
        bp = self.server.config.base_path
        if bp != "/" and (raw_path == bp or raw_path.startswith(bp + "/")):
            stripped = raw_path[len(bp) :]
            return stripped if stripped.startswith("/") else "/" + stripped
        return raw_path

    def _client_ip(self) -> str:
        if self.server.config.trust_proxy_headers:
            xff = self.headers.get("X-Forwarded-For", "").strip()
            if xff:
                return xff.split(",")[0].strip()
            xri = self.headers.get("X-Real-IP", "").strip()
            if xri:
                return xri
        return self.client_address[0] if self.client_address else "unknown"

    def _extract_session_cookie(self, cookie_name: str = "scruple_sid") -> str:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return ""
        jar = SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return ""
        morsel = jar.get(cookie_name)
        return morsel.value if morsel is not None else ""

    def _authenticated_pubkey(self) -> str | None:
        cfg = self.server.config
        if not cfg.auth_required:
            return None
        token = self._extract_session_cookie()
        return self.server.sessions.verify(token, cfg.allowed_pubkeys_hex)

    def _metrics_authorized(self) -> bool:
        cfg = self.server.config
        if not cfg.auth_required:
            return True
        if self._authenticated_pubkey() is not None:
            return True
        if cfg.metrics_scrape_token:
            auth_hdr = self.headers.get("Authorization", "")
            if auth_hdr.startswith("Bearer "):
                tok = auth_hdr[len("Bearer ") :].strip()
                if hmac.compare_digest(tok, cfg.metrics_scrape_token):
                    return True
        return False

    def _expected_login_url(self) -> str:
        cfg = self.server.config
        if cfg.expected_url:
            return cfg.expected_url
        scheme = "https" if cfg.behind_tls else "http"
        host = self.headers.get("Host") or f"{cfg.bind}:{cfg.port}"
        return f"{scheme}://{host}{cfg.api_path('/api/v1/auth/login')}"

    def _send_bytes(
        self,
        code: int,
        body: bytes,
        ctype: str,
        set_cookie: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        extra = dict(extra_headers or {})
        cache_ctrl = extra.pop("Cache-Control", "no-store")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_ctrl)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", self.server.csp_header)
        if set_cookie is not None:
            self.send_header("Set-Cookie", set_cookie)
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(
        self,
        code: int,
        payload: Any,
        set_cookie: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self._send_bytes(
            code,
            body,
            "application/json; charset=utf-8",
            set_cookie=set_cookie,
            extra_headers=extra_headers,
        )

    def _enforce_rate_limit(self, limiter: RateLimiter) -> bool:
        allowed, retry_after = limiter.allow(self._client_ip())
        if allowed:
            return True
        self._send_json(
            HTTPStatus.TOO_MANY_REQUESTS,
            {"ok": False, "error": "rate limit exceeded"},
            extra_headers={"Retry-After": str(retry_after)},
        )
        return False

    def _apply_vps_unmask(self, payload: Any, rig_id: str | None = None) -> Any:
        """D6: enrich masked watch_only payloads from RAM sidecar for authenticated owners only."""
        cfg = self.server.config
        if not (cfg.deploy_target == "vps" and cfg.vps_unmask_addresses and cfg.auth_required):
            return payload
        if self._authenticated_pubkey() is None:
            return payload
        snap = self.server.vps_unmask_for(rig_id)
        if not snap or not isinstance(payload, dict):
            return payload
        wo = payload.get("watch_only")
        if isinstance(wo, dict):
            wo["masked"] = False
            if snap.get("per_address"):
                wo["per_address"] = snap["per_address"]
            if snap.get("addresses"):
                wo["addresses"] = snap["addresses"]
        return payload

    def _require_auth(self) -> bool:
        if not self.server.config.auth_required:
            return True
        if self._authenticated_pubkey() is not None:
            return True
        self._send_json(
            HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"}
        )
        return False

    def _is_private_unlocked(self) -> bool:
        cfg = self.server.config
        if not cfg.private_wallets_enabled:
            return False
        ptok = self._extract_session_cookie("scruple_priv")
        if ptok and self.server.private_sessions.verify(ptok, {"private"}) is not None:
            return True
        # When no separate private token is configured on an auth-protected Nostr server,
        # a valid Nostr session also unlocks the private page.
        if not cfg.private_wallets_token_hash and cfg.auth_required:
            return self._authenticated_pubkey() is not None
        return False

    def _require_private_auth(self) -> bool:
        cfg = self.server.config
        if not cfg.private_wallets_enabled:
            self._send_json(404, {"ok": False, "error": "not found"})
            return False
        if self._is_private_unlocked():
            return True
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"ok": False, "error": "private_unlock_required", "unlocked": False},
            extra_headers={"Cache-Control": "private, no-store"},
        )
        return False

    def _serve_private_overview(self) -> None:
        cfg = self.server.config
        with self.server.private_store_lock:
            snap = self.server._private_snap
            snap_ts = self.server._private_snap_ts
        if snap is None and cfg.deploy_target == "local":
            # Same-machine local server can read the collector's local private snapshot file
            p = Path(cfg.log_dir).parent / "private_wallets_snapshot.json"
            try:
                if p.is_file() and p.stat().st_size <= 4 * 1024 * 1024:
                    st = p.stat().st_mtime
                    loaded = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict) and loaded.get("private_schema") == "private_wallets_v1":
                        if snap is None or st >= snap_ts - 1:
                            with self.server.private_store_lock:
                                self.server._private_snap = loaded
                                self.server._private_snap_ts = st
                            snap, snap_ts = loaded, st
            except Exception:
                pass
        if snap is None:
            self._send_json(
                200,
                {"ok": True, "unlocked": True, "empty": True,
                 "message": "No private snapshot yet — collector pushes every 60s once private_wallets is configured on the collector."},
                extra_headers={"Cache-Control": "private, no-store"},
            )
            return
        out = copy.deepcopy(snap)
        # Non-fatal rich-list rank lookup per tracked wallet from cached public snapshot
        try:
            self.server.rich_list.get(rig_height=out.get("height"))
            with self.server.rich_list._lock:
                idx = self.server.rich_list._index_for(self.server.rich_list._mem)
            if idx is not None:
                for w in (out.get("wallets") or []):
                    if isinstance(w, dict) and w.get("address"):
                        pos = idx.position(w["address"])
                        w["richlist_rank"] = pos.get("rank")
                        w["rank_known"] = bool(pos.get("rank_known"))
        except Exception:
            pass
        out["ok"] = True
        out["unlocked"] = True
        out["received_at"] = snap_ts
        out["server_age_secs"] = max(0, int(time.time() - snap_ts))
        self._send_json(200, out, extra_headers={"Cache-Control": "private, no-store"})

    def _check_loopback_host(self) -> bool:
        cfg = self.server.config
        if cfg.is_loopback and not cfg.auth_required:
            raw_host = self.headers.get("Host", "").strip()
            if raw_host:
                host_only = (urlparse(f"http://{raw_host}").hostname or "").lower()
                if host_only not in {"127.0.0.1", "localhost", "::1"}:
                    self._send_json(
                        HTTPStatus.FORBIDDEN, {"ok": False, "error": "forbidden host"}
                    )
                    return False
        return True

    def _check_same_origin(self) -> bool:
        sfs = self.headers.get("Sec-Fetch-Site", "").strip().lower()
        if sfs and sfs not in ("same-origin", "none"):
            self._send_json(
                HTTPStatus.FORBIDDEN, {"ok": False, "error": "cross-origin request blocked"}
            )
            return False
        origin = self.headers.get("Origin", "").strip()
        if origin:
            orig_netloc = urlparse(origin).netloc.lower()
            host_hdr = self.headers.get("Host", "").strip().lower()
            expected_netloc = (
                urlparse(self.server.config.expected_url).netloc.lower()
                if self.server.config.expected_url
                else ""
            )
            allowed = {x for x in (host_hdr, expected_netloc) if x}
            if not orig_netloc or (allowed and orig_netloc not in allowed):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "cross-origin request blocked"},
                )
                return False
        return True

    def _is_settings_writable(self) -> bool:
        cfg_path = self.server.config_path
        if cfg_path is not None:
            parent_ok = os.access(cfg_path.parent, os.W_OK)
            file_ok = (not cfg_path.exists()) or os.access(cfg_path, os.W_OK)
            return bool(parent_ok and file_ok)
        return self.server.config.deploy_target == "local"

    def _read_bounded_body(self, limit: int = MAX_AUTH_BODY_BYTES) -> bytes | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid content-length"})
            return None
        if length < 0:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid content-length"})
            return None
        if length > limit:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "payload too large"})
            return None
        return self.rfile.read(length) if length > 0 else b""

    def do_GET(self) -> None:
        if not self._check_loopback_host():
            return
        parsed = urlparse(self.path)
        route = self._strip_base_path(parsed.path)
        cfg = self.server.config

        if route in ("/", "/index.html"):
            self._send_bytes(
                200,
                self.server.page_html,
                "text/html; charset=utf-8",
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if route == "/static/app.js":
            self._send_bytes(
                200,
                self.server.app_js,
                "application/javascript; charset=utf-8",
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if route == "/static/field.js":
            self._send_bytes(
                200,
                self.server.field_js,
                "application/javascript; charset=utf-8",
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if route == "/static/wallets.js":
            self._send_bytes(
                200,
                self.server.wallets_js,
                "application/javascript; charset=utf-8",
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if route == "/static/skyline.js":
            self._send_bytes(
                200,
                self.server.skyline_js,
                "application/javascript; charset=utf-8",
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if route == "/static/richlist.js":
            self._send_bytes(
                200,
                self.server.richlist_js,
                "application/javascript; charset=utf-8",
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if route == "/static/chain.js":
            self._send_bytes(
                200,
                self.server.chain_js,
                "application/javascript; charset=utf-8",
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if route == "/static/brand.css":
            self._send_bytes(
                200,
                self.server.brand_css,
                "text/css; charset=utf-8",
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if route == "/site.webmanifest":
            self._send_bytes(
                200,
                self.server.manifest_json,
                "application/manifest+json; charset=utf-8",
                extra_headers={"Cache-Control": "public, max-age=86400"},
            )
            return

        if route == "/favicon.ico":
            ico_path = (self.server.static_assets_dir / "favicon.ico").resolve()
            if ico_path.exists():
                self._send_bytes(
                    200,
                    ico_path.read_bytes(),
                    "image/x-icon",
                    extra_headers={"Cache-Control": "public, max-age=86400"},
                )
            else:
                self._send_json(404, {"ok": False, "error": "not found"})
            return

        if route.startswith("/static/assets/"):
            fname = unquote(route[len("/static/assets/") :])
            if not _ASSET_NAME_RE.match(fname) or ".." in fname:
                self._send_json(400, {"ok": False, "error": "invalid asset name"})
                return
            candidate = (self.server.static_assets_dir / fname).resolve()
            if candidate.parent != self.server.static_assets_dir or not candidate.is_file():
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            mime = _ASSET_MIME.get(candidate.suffix.lower())
            if mime is None:
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            self._send_bytes(
                200,
                candidate.read_bytes(),
                mime,
                extra_headers={"Cache-Control": "public, max-age=86400"},
            )
            return

        if route == "/static/nip46.bundle.js":
            if not cfg.nip46_enabled or not self.server.nip46_bundle_js:
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            self._send_bytes(
                200,
                self.server.nip46_bundle_js,
                "application/javascript; charset=utf-8",
            )
            return

        if route == "/api/v1/auth/status":
            authed = (not cfg.auth_required) or (self._authenticated_pubkey() is not None)
            self._send_json(
                200,
                {
                    "ok": True,
                    "auth_required": cfg.auth_required,
                    "authenticated": authed,
                    "deploy_target": cfg.deploy_target,
                    "nip46_enabled": cfg.nip46_enabled,
                    "nip46_relays": list(cfg.nip46_relays) if cfg.nip46_enabled else [],
                    "log_key": logcrypt.runtime_key_info(),
                },
            )
            return

        if route == "/metrics":
            if not cfg.metrics_enabled:
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            if not self._metrics_authorized():
                self._send_json(
                    HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"}
                )
                return
            is_vps = cfg.deploy_target == "vps"
            mask_addr = is_vps or cfg.watch_only_mask_addresses
            fleet = fleet_snapshot(
                cfg.log_dir,
                stale_after_secs=cfg.stale_after_secs,
                vps_scrub=is_vps,
                mask_addresses=mask_addr,
            )
            wallet = wallet_summary(
                cfg.log_dir,
                stale_after_secs=cfg.stale_after_secs,
                vps_scrub=is_vps,
                mask_addresses=mask_addr,
            )
            text = render_prometheus_metrics(fleet, wallet).encode("utf-8")
            self._send_bytes(200, text, "text/plain; version=0.0.4; charset=utf-8")
            return

        is_vps = cfg.deploy_target == "vps"
        mask_addr = is_vps or cfg.watch_only_mask_addresses

        if route in ("/api/v1/state", "/api/state"):
            if not self._require_auth():
                return
            rec = latest_record(
                cfg.log_dir,
                stale_after_secs=cfg.stale_after_secs,
                vps_scrub=is_vps,
                mask_addresses=mask_addr,
            )
            if rec is None:
                self._send_json(404, {"ok": False, "error": "no data"})
                return
            self._send_json(200, self._apply_vps_unmask(rec, rec.get("rig_id")))
            return

        if route == "/api/v1/fleet":
            if not self._require_auth():
                return
            self._send_json(
                200,
                fleet_snapshot(
                    cfg.log_dir,
                    stale_after_secs=cfg.stale_after_secs,
                    vps_scrub=is_vps,
                    mask_addresses=mask_addr,
                ),
            )
            return

        if route.startswith("/api/v1/rig/"):
            if not self._require_auth():
                return
            raw_rid = unquote(route[len("/api/v1/rig/") :])
            try:
                clean_rid = validate_rig_id(raw_rid)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid rig id"})
                return
            rec = rig_latest(
                cfg.log_dir,
                clean_rid,
                stale_after_secs=cfg.stale_after_secs,
                vps_scrub=is_vps,
                mask_addresses=mask_addr,
            )
            if rec is None:
                self._send_json(404, {"ok": False, "error": "rig not found"})
                return
            self._send_json(200, self._apply_vps_unmask(rec, clean_rid))
            return

        if route == "/api/v1/wallet":
            if not self._require_auth():
                return
            wsum = wallet_summary(
                cfg.log_dir,
                stale_after_secs=cfg.stale_after_secs,
                vps_scrub=is_vps,
                mask_addresses=mask_addr,
            )
            if cfg.deploy_target == "vps" and cfg.vps_unmask_addresses and self._authenticated_pubkey() is not None:
                snap = self.server.vps_unmask_for(None)
                if snap and isinstance(wsum, dict):
                    if snap.get("per_address"):
                        wsum["per_address"] = snap["per_address"]
                    if snap.get("addresses"):
                        wsum["addresses"] = snap["addresses"]
                        wsum["masked"] = False
            self._send_json(200, wsum)
            return

        if route == "/api/v1/config":
            if not self._require_auth():
                return
            wo_addrs = [
                mask_address(a) if (mask_addr and is_valid_scruple_address(a)) else a
                for a in cfg.watch_only_addresses
            ]
            self._send_json(
                200,
                {
                    "ok": True,
                    "server": {
                        "mode": cfg.mode,
                        "deploy_target": cfg.deploy_target,
                        "bind": cfg.bind,
                        "port": cfg.port,
                        "base_path": cfg.base_path,
                        "behind_tls": cfg.behind_tls,
                        "auth_mode": cfg.auth_mode,
                        "nip46_enabled": cfg.nip46_enabled,
                        "stale_after_secs": cfg.stale_after_secs,
                        "max_history_hours": cfg.max_history_hours,
                    },
                    "watch_only": {
                        "enabled": cfg.watch_only_enabled,
                        "mask_addresses": cfg.watch_only_mask_addresses,
                        "addresses": wo_addrs,
                    },
                    "collector": {
                        "rig_id": cfg.collector_rig_id,
                        "transport": cfg.collector_transport,
                        "ssh_host": None if is_vps else (cfg.collector_ssh_host or None),
                        "rpc_url": None if is_vps else cfg.collector_rpc_url,
                        "node_data_dir": (
                            str(cfg.collector_node_data_dir)
                            if cfg.collector_node_data_dir is not None
                            else ""
                        )
                        if cfg.deploy_target == "local"
                        else None,
                        "expected_hugepages": cfg.collector_expected_hugepages,
                        "expected_governor": cfg.collector_expected_governor or None,
                        "window": f"{cfg.collector_window_start_hour}:00-{cfg.collector_window_end_hour}:00",
                        "window_start_hour": cfg.collector_window_start_hour,
                        "window_end_hour": cfg.collector_window_end_hour,
                        "rated_tdp_watts": cfg.collector_rated_tdp_watts,
                        "external_apis": cfg.collector_external_apis,
                        "pool_miner_api_enabled": cfg.collector_pool_miner_api_enabled,
                        "pool_api_url": cfg.collector_pool_api_url,
                        "miner_units": cfg.collector_miner_units,
                    },
                    "settings_writable": self._is_settings_writable(),
                },
            )
            return

        if route == "/api/v1/logs":
            if not self._require_auth():
                return
            if cfg.deploy_target == "vps":
                self._send_json(200, {"ok": True, "disabled": True, "lines": []})
                return
            qs = parse_qs(parsed.query)
            raw_rig = qs.get("rig", [None])[0]
            clean_rig: str | None = None
            if raw_rig:
                try:
                    clean_rig = validate_rig_id(raw_rig)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
            rec = (
                rig_latest(
                    cfg.log_dir,
                    clean_rig,
                    stale_after_secs=cfg.stale_after_secs,
                    vps_scrub=False,
                    mask_addresses=cfg.watch_only_mask_addresses,
                )
                if clean_rig
                else latest_record(
                    cfg.log_dir,
                    stale_after_secs=cfg.stale_after_secs,
                    vps_scrub=False,
                    mask_addresses=cfg.watch_only_mask_addresses,
                )
            )
            self._send_json(
                200,
                {
                    "ok": True,
                    "disabled": False,
                    "rig_id": rec.get("rig_id") if rec else clean_rig,
                    "collected_at": rec.get("collected_at") if rec else None,
                    "lines": (rec.get("recent_logs") if rec else None) or [],
                },
            )
            return

        if route in ("/api/v1/history", "/api/history"):
            if not self._require_auth():
                return
            qs = parse_qs(parsed.query)
            raw_hours = qs.get("hours", [None])[0]
            raw_rig = qs.get("rig", [None])[0]
            try:
                hours = parse_hours_param(
                    raw_hours, default=6.0, max_hours=cfg.max_history_hours
                )
                clean_rig = validate_rig_id(raw_rig) if raw_rig else None
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return
            hcache = self.server._history_cache
            ck = (hours, clean_rig)
            now_ts = time.time()
            ent = hcache.get(ck)
            if ent is not None and (now_ts - ent[0]) < 20.0:
                hist = ent[1]
            else:
                hist = load_history(cfg.log_dir, hours=hours, rig_id=clean_rig)
                hcache[ck] = (now_ts, hist)
                if len(hcache) > 64:
                    hcache.clear()
            self._send_json(
                200,
                {
                    "ok": True,
                    "hours": hours,
                    "rig_id": clean_rig,
                    "summary": hist["summary"],
                    "points": hist["points"],
                },
            )
            return

        if route == "/api/v1/richlist":
            if not self._require_auth():
                return
            rig_h = None
            try:
                latest_r = latest_record(
                    cfg.log_dir, stale_after_secs=cfg.stale_after_secs, vps_scrub=is_vps, mask_addresses=False
                )
                if latest_r and isinstance((latest_r.get("node") or {}).get("height"), int):
                    rig_h = int(latest_r["node"]["height"])
            except Exception:
                rig_h = None
            self._send_json(200, self.server.rich_list.get(rig_height=rig_h))
            return

        if route == "/api/v1/richlist/position":
            if not self._require_auth():
                return
            latest_r = None
            try:
                latest_r = latest_record(
                    cfg.log_dir, stale_after_secs=cfg.stale_after_secs, vps_scrub=is_vps, mask_addresses=False
                )
            except Exception:
                latest_r = None
            qs = parse_qs(parsed.query)
            raw_addrs = qs.get("addr", []) or qs.get("addrs", [])
            query_addrs: list[str] = []
            for chunk in raw_addrs:
                query_addrs.extend([x.strip() for x in str(chunk).split(",") if x.strip()])
            if (
                cfg.deploy_target == "vps"
                and cfg.vps_unmask_addresses
                and latest_r is not None
                and self._authenticated_pubkey() is not None
            ):
                snap = self.server.vps_unmask_for(latest_r.get("rig_id"))
                if snap and isinstance(latest_r, dict):
                    wo = latest_r.setdefault("watch_only", {})
                    if isinstance(wo, dict):
                        wo["masked"] = False
                        if snap.get("per_address"):
                            wo["per_address"] = snap["per_address"]
                        if snap.get("addresses"):
                            wo["addresses"] = snap["addresses"]
            payload = self.server.rich_list.position_response(
                watch_addresses=list(cfg.watch_only_addresses or []),
                watch_labels=list(getattr(cfg, "watch_only_labels", []) or []),
                extra_addresses=list(getattr(cfg, "richlist_extra_addresses", []) or []),
                extra_labels=list(getattr(cfg, "richlist_labels", []) or []),
                latest_rec=latest_r,
                query_addrs=query_addrs,
            )
            self._send_json(200, payload)
            return

        if route == "/api/v1/private/status":
            self._send_json(
                200,
                {
                    "ok": True,
                    "enabled": bool(cfg.private_wallets_enabled),
                    "unlocked": self._is_private_unlocked(),
                    "has_data": self.server._private_snap is not None,
                },
                extra_headers={"Cache-Control": "private, no-store"},
            )
            return

        if route == "/api/v1/private/overview":
            if not self._require_private_auth():
                return
            self._serve_private_overview()
            return

        if route == "/api/v1/skyline":
            if not self._require_auth():
                return
            qs = parse_qs(parsed.query)
            raw_t0 = qs.get("t0", [None])[0]
            raw_t1 = qs.get("t1", [None])[0]
            if raw_t0 is not None or raw_t1 is not None:
                try:
                    t0 = int(float(raw_t0))
                    t1 = int(float(raw_t1))
                except (TypeError, ValueError):
                    self._send_json(400, {"ok": False, "error": "t0 and t1 must be numbers"})
                    return
                try:
                    scope_q = str(qs.get("scope", ["fleet"])[0]).strip()
                    w_q = str(qs.get("worker", [""])[0])[:80] or None
                    self._send_json(200, self.server.skyline.inspect(t0, t1, scope=scope_q, worker=w_q))
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return
            scope = str(qs.get("scope", ["fleet"])[0]).strip()
            if scope not in ("fleet", "network", "solo", "worker"):
                self._send_json(400, {"ok": False, "error": "invalid scope"})
                return
            worker = qs.get("worker", [None])[0]
            if worker is not None:
                worker = str(worker)[:80]
            raw_h = str(qs.get("hours", ["24"])[0]).strip().lower()
            try:
                hours = 0.0 if raw_h in ("all", "0") else float(raw_h)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid hours"})
                return
            if hours not in (0.0, 6.0, 24.0, 168.0, 720.0):
                self._send_json(400, {"ok": False, "error": "hours must be all, 6, 24, 168, or 720"})
                return
            try:
                buckets = int(qs.get("buckets", ["72"])[0])
            except ValueError:
                buckets = 72
            latest_r = None
            try:
                latest_r = latest_record(cfg.log_dir, stale_after_secs=cfg.stale_after_secs, vps_scrub=is_vps, mask_addresses=False)
            except Exception:
                latest_r = None
            self._send_json(200, self.server.skyline.get(hours, buckets, latest_rec=latest_r, scope=scope, worker=worker))
            return

        if route == "/api/v1/versus":
            if not self._require_auth():
                return
            qs = parse_qs(parsed.query)
            raw_h = str(qs.get("hours", ["24"])[0]).strip().lower()
            if raw_h in ("all", "0"):
                hkey, hours_val = "all", None
            elif raw_h in ("24", "24.0", "24h"):
                hkey, hours_val = "24", 24.0
            elif raw_h in ("168", "168.0", "7d"):
                hkey, hours_val = "168", 168.0
            else:
                self._send_json(400, {"ok": False, "error": "hours must be 24, 168, or all"})
                return
            vcache = self.server._versus_cache
            with self.server._versus_lock:
                ent = vcache.get(hkey)
                now_c = time.time()
                if ent is not None and (now_c - ent[0]) < 45.0:
                    payload = ent[1]
                else:
                    payload = compute_versus(cfg.log_dir, hours_val)
                    if payload.get("ok"):
                        vcache[hkey] = (now_c, payload)
            self._send_json(200, payload)
            return

        if route == "/api/v1/chain-board":
            if not self._require_auth():
                return
            rig_node = None
            try:
                rig_node = latest_record(
                    cfg.log_dir,
                    stale_after_secs=cfg.stale_after_secs,
                    vps_scrub=is_vps,
                    mask_addresses=False,
                )
            except Exception:
                rig_node = None
            self._send_json(200, self.server.chain_board.get(rig_node=rig_node))
            return

        if route in ("/api/v1/health", "/api/health"):
            if cfg.auth_required and not self._require_auth():
                return
            self._send_json(
                200,
                health_summary(
                    cfg.log_dir,
                    self.server.start_time,
                    cfg.auth_mode,
                    __version__,
                ),
            )
            return

        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:
        if not self._check_loopback_host():
            return
        parsed = urlparse(self.path)
        route = self._strip_base_path(parsed.path)
        cfg = self.server.config

        if route == "/api/v1/auth/challenge":
            if not cfg.auth_required:
                self._send_json(400, {"ok": False, "error": "nostr auth is not enabled"})
                return
            if not self._enforce_rate_limit(self.server.auth_limiter):
                return
            nonce, expires_in = self.server.challenges.issue()
            self._send_json(
                200,
                {
                    "ok": True,
                    "challenge": nonce,
                    "url": self._expected_login_url(),
                    "method": "POST",
                    "kind": NIP98_KIND,
                    "expires_in": expires_in,
                },
            )
            return

        if route == "/api/v1/auth/login":
            if not cfg.auth_required:
                self._send_json(400, {"ok": False, "error": "nostr auth is not enabled"})
                return
            if not self._enforce_rate_limit(self.server.auth_limiter):
                return
            raw_body = self._read_bounded_body(MAX_AUTH_BODY_BYTES)
            if raw_body is None:
                return
            ok, detail = verify_nip98_login(
                header_value=self.headers.get("Authorization", ""),
                raw_body=raw_body,
                method="POST",
                expected_url=self._expected_login_url(),
                allowed_pubkeys=cfg.allowed_pubkeys_hex,
                challenge_store=self.server.challenges,
                max_age=cfg.max_event_age_secs,
            )
            if not ok:
                sys.stderr.write(f"AUTH-DENY reason={detail}\n")
                sys.stderr.flush()
                self._send_json(
                    HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"}
                )
                return

            token = self.server.sessions.create(detail)
            cookie = build_session_cookie(
                token,
                cookie_path=cfg.cookie_path(),
                max_age=cfg.session_ttl_secs,
                behind_tls=cfg.behind_tls,
            )
            sys.stderr.write(f"AUTH-OK pubkey={detail[:16]}...\n")
            sys.stderr.flush()
            self._send_json(200, {"ok": True, "authenticated": True}, set_cookie=cookie)
            return

        if route == "/api/v1/auth/logout":
            if not self._check_same_origin():
                return
            token = self._extract_session_cookie()
            self.server.sessions.revoke(token)
            clear = build_clear_cookie(
                cookie_path=cfg.cookie_path(), behind_tls=cfg.behind_tls
            )
            self._send_json(200, {"ok": True, "authenticated": False}, set_cookie=clear)
            return

        if route == "/api/v1/ingest":
            if not cfg.ingest_enabled:
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            ingest_tokens = self.server.effective_ingest_tokens()
            if not ingest_tokens:
                self._send_json(404, {"ok": False, "error": "ingest not configured"})
                return
            if not self._enforce_rate_limit(self.server.ingest_limiter):
                return
            raw_body = self._read_bounded_body(cfg.ingest_max_body_bytes)
            if raw_body is None:
                return

            ok, detail = verify_ingest_request(
                rig_id=self.headers.get("X-Scruple-Rig", ""),
                ts_header=self.headers.get("X-Scruple-Timestamp", ""),
                nonce=self.headers.get("X-Scruple-Nonce", ""),
                sig_header=self.headers.get("X-Scruple-Signature", ""),
                raw_body=raw_body,
                rig_tokens=ingest_tokens,
                replay_cache=self.server.ingest_replay,
                max_skew_secs=cfg.ingest_max_skew_secs,
            )
            if not ok:
                sys.stderr.write(f"INGEST-DENY reason={detail}\n")
                sys.stderr.flush()
                self._send_json(
                    HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"}
                )
                return

            # Log-at-rest key delivered by the authenticated collector (memory only)
            lk_hdr = self.headers.get("X-Scruple-Log-Key", "").strip()
            if lk_hdr:
                if logcrypt.set_runtime_key_from_b64(lk_hdr):
                    sys.stderr.write("LOGKEY-DELIVERED\n")
                    sys.stderr.flush()

            try:
                record = json.loads(raw_body.decode("utf-8"))
            except Exception:
                self._send_json(400, {"ok": False, "error": "invalid JSON body"})
                return
            if not isinstance(record, dict) or not isinstance(record.get("collected_at"), str):
                self._send_json(400, {"ok": False, "error": "missing collected_at"})
                return
            try:
                datetime.strptime(record["collected_at"], "%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid collected_at format"})
                return

            # Enforce authenticated rig_id (prevents cross-rig spoofing) & scrub transient/VPS fields
            record["rig_id"] = detail
            record.pop("fresh", None)
            record.pop("source", None)
            # D6: capture per_address into RAM-only sidecar before VPS/log scrub (gated)
            self.server.vps_unmask_capture(detail, record)
            is_vps = cfg.deploy_target == "vps"
            mask_addr = is_vps or cfg.watch_only_mask_addresses
            if is_vps or mask_addr:
                record = scrub_record_for_vps(
                    record,
                    rig_id=detail,
                    mask_addresses=mask_addr,
                    strip_network=is_vps,
                )
            append_jsonl(cfg.log_dir, record)
            self.server._history_cache.clear()
            try:
                prune_old_logs(cfg.log_dir, getattr(cfg, "log_retention_days", 30))
            except Exception:
                pass
            self._send_json(200, {"ok": True, "rig_id": detail})
            return

        if route == "/api/v1/ingest/net-headers":
            if not cfg.ingest_enabled:
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            ingest_tokens = self.server.effective_ingest_tokens()
            if not ingest_tokens:
                self._send_json(404, {"ok": False, "error": "ingest not configured"})
                return
            if not self._enforce_rate_limit(self.server.ingest_limiter):
                return
            raw_body = self._read_bounded_body(1048576)
            if raw_body is None:
                return
            ok, detail = verify_ingest_request(
                rig_id=self.headers.get("X-Scruple-Rig", ""),
                ts_header=self.headers.get("X-Scruple-Timestamp", ""),
                nonce=self.headers.get("X-Scruple-Nonce", ""),
                sig_header=self.headers.get("X-Scruple-Signature", ""),
                raw_body=raw_body,
                rig_tokens=ingest_tokens,
                replay_cache=self.server.ingest_replay,
                max_skew_secs=cfg.ingest_max_skew_secs,
            )
            if not ok:
                sys.stderr.write(f"HDR-INGEST-DENY reason={detail}\n")
                sys.stderr.flush()
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"})
                return
            try:
                data = json.loads(raw_body.decode("utf-8"))
                res = self.server.skyline.ingest_headers(data)
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return
            except Exception:
                self._send_json(400, {"ok": False, "error": "invalid header payload"})
                return
            self._send_json(200, res)
            return

        if route == "/api/v1/ingest/private-activity":
            if not cfg.ingest_enabled:
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            ingest_tokens = self.server.effective_ingest_tokens()
            if not ingest_tokens:
                self._send_json(404, {"ok": False, "error": "ingest not configured"})
                return
            if not self._enforce_rate_limit(self.server.ingest_limiter):
                return
            raw_body = self._read_bounded_body(1048576)
            if raw_body is None:
                return
            ok, detail = verify_ingest_request(
                rig_id=self.headers.get("X-Scruple-Rig", ""),
                ts_header=self.headers.get("X-Scruple-Timestamp", ""),
                nonce=self.headers.get("X-Scruple-Nonce", ""),
                sig_header=self.headers.get("X-Scruple-Signature", ""),
                raw_body=raw_body,
                rig_tokens=ingest_tokens,
                replay_cache=self.server.ingest_replay,
                max_skew_secs=cfg.ingest_max_skew_secs,
            )
            if not ok:
                sys.stderr.write(f"PRIV-INGEST-DENY reason={detail}\n")
                sys.stderr.flush()
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"})
                return
            try:
                data = json.loads(raw_body.decode("utf-8"))
            except Exception:
                self._send_json(400, {"ok": False, "error": "invalid JSON body"})
                return
            if (
                not isinstance(data, dict)
                or data.get("private_schema") != "private_wallets_v1"
                or not isinstance(data.get("wallets"), list)
                or not isinstance(data.get("activity"), list)
                or not isinstance(data.get("collected_at"), str)
            ):
                self._send_json(400, {"ok": False, "error": "invalid private snapshot payload"})
                return
            data["activity"] = data["activity"][:500]
            # RAM-only store on dashboard server — NEVER written to logs or disk here.
            with self.server.private_store_lock:
                self.server._private_snap = data
                self.server._private_snap_ts = time.time()
            self._send_json(200, {"ok": True, "wallets": len(data["wallets"]), "stored": "memory"})
            return

        if route == "/api/v1/private/unlock":
            if not self._check_same_origin():
                return
            if not cfg.private_wallets_enabled:
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            if not self._enforce_rate_limit(self.server.private_limiter):
                return
            raw_body = self._read_bounded_body(8192)
            if raw_body is None:
                return
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except Exception:
                body = {}
            token_in = str((body or {}).get("token") or "") if isinstance(body, dict) else ""
            ok_token = False
            if cfg.private_wallets_token_hash and token_in:
                import hashlib as _hl, hmac as _hm
                digest = _hl.sha256(token_in.encode("utf-8")).hexdigest()
                ok_token = _hm.compare_digest(digest, cfg.private_wallets_token_hash)
            elif not cfg.private_wallets_token_hash and cfg.auth_required:
                ok_token = self._authenticated_pubkey() is not None
            if not ok_token:
                sys.stderr.write("PRIVATE-UNLOCK-DENY\n")
                sys.stderr.flush()
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "unlocked": False, "error": "invalid private token"})
                return
            tok = self.server.private_sessions.create("private")
            cookie = build_session_cookie(
                tok, cookie_path=cfg.cookie_path(), max_age=7200, behind_tls=cfg.behind_tls, name="scruple_priv"
            )
            self._send_json(
                200, {"ok": True, "unlocked": True}, set_cookie=cookie,
                extra_headers={"Cache-Control": "private, no-store"},
            )
            return

        if route == "/api/v1/private/lock":
            if not self._check_same_origin():
                return
            ptok = self._extract_session_cookie("scruple_priv")
            if ptok:
                self.server.private_sessions.revoke(ptok)
            clear = build_clear_cookie(
                cookie_path=cfg.cookie_path(), behind_tls=cfg.behind_tls, name="scruple_priv"
            )
            self._send_json(
                200, {"ok": True, "unlocked": False}, set_cookie=clear,
                extra_headers={"Cache-Control": "private, no-store"},
            )
            return

        if route == "/api/v1/settings":
            if not self._check_same_origin():
                return
            if not self._require_auth():
                return
            if not self._is_settings_writable():
                self._send_json(
                    HTTPStatus.FORBIDDEN, {"ok": False, "error": "configuration is read-only"}
                )
                return
            if not self._enforce_rate_limit(self.server.settings_limiter):
                return
            ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._send_json(400, {"ok": False, "error": "Content-Type must be application/json"})
                return
            raw_body = self._read_bounded_body(MAX_AUTH_BODY_BYTES)
            if raw_body is None:
                return
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except Exception:
                self._send_json(400, {"ok": False, "error": "invalid JSON body"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"ok": False, "error": "body must be a JSON object"})
                return

            allowed_keys = {
                "watch_only_addresses",
                "watch_only_mask_addresses",
                "pool_miner_api_enabled",
                "pool_api_url",
                "window_start_hour",
                "window_end_hour",
                "rated_tdp_watts",
                "rpc_url",
                "node_data_dir",
            }
            for k in payload:
                if k not in allowed_keys:
                    self._send_json(400, {"ok": False, "error": f"unsupported setting: {k}"})
                    return

            if cfg.deploy_target == "vps" and ("rpc_url" in payload or "node_data_dir" in payload):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "local node settings are disabled in vps mode"},
                )
                return

            persisted: dict[str, Any] = {}
            if "watch_only_addresses" in payload:
                raw_addrs = payload["watch_only_addresses"]
                if not isinstance(raw_addrs, list) or len(raw_addrs) > 20:
                    self._send_json(400, {"ok": False, "error": "watch_only_addresses must be a list of <= 20 addresses"})
                    return
                masked_map = {
                    mask_address(orig): orig
                    for orig in cfg.watch_only_addresses
                    if is_valid_scruple_address(orig)
                }
                clean_addrs: list[str] = []
                for item in raw_addrs:
                    if not isinstance(item, str):
                        self._send_json(400, {"ok": False, "error": "address must be a string"})
                        return
                    s = item.strip()
                    if not s:
                        continue
                    if s in masked_map:
                        s = masked_map[s]
                    if s.lower().startswith("nsec1") or not is_valid_scruple_address(s):
                        self._send_json(400, {"ok": False, "error": f"invalid Scruple address: {s[:20]}"})
                        return
                    if s not in clean_addrs:
                        clean_addrs.append(s)
                persisted["watch_only_addresses"] = clean_addrs

            if "watch_only_mask_addresses" in payload:
                v = payload["watch_only_mask_addresses"]
                if not isinstance(v, bool):
                    self._send_json(400, {"ok": False, "error": "watch_only_mask_addresses must be boolean"})
                    return
                persisted["watch_only_mask_addresses"] = v

            if "pool_miner_api_enabled" in payload:
                v = payload["pool_miner_api_enabled"]
                if not isinstance(v, bool):
                    self._send_json(400, {"ok": False, "error": "pool_miner_api_enabled must be boolean"})
                    return
                persisted["pool_miner_api_enabled"] = v
                if v:
                    persisted["external_apis"] = True

            if "pool_api_url" in payload:
                if cfg.deploy_target != "local":
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "pool_api_url is only editable in local deploy target"},
                    )
                    return
                v = payload["pool_api_url"]
                if not isinstance(v, str):
                    self._send_json(400, {"ok": False, "error": "pool_api_url must be a string"})
                    return
                try:
                    cleaned = validate_upstream_url(v, "pool_api_url")
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                persisted["pool_api_url"] = cleaned

            if "window_start_hour" in payload:
                v = payload["window_start_hour"]
                if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 23):
                    self._send_json(400, {"ok": False, "error": "window_start_hour must be integer 0..23"})
                    return
                persisted["window_start_hour"] = v

            if "window_end_hour" in payload:
                v = payload["window_end_hour"]
                if isinstance(v, bool) or not isinstance(v, int) or not (1 <= v <= 24):
                    self._send_json(400, {"ok": False, "error": "window_end_hour must be integer 1..24"})
                    return
                persisted["window_end_hour"] = v

            if "rated_tdp_watts" in payload:
                v = payload["rated_tdp_watts"]
                if v is None:
                    persisted["rated_tdp_watts"] = None
                elif isinstance(v, bool) or not isinstance(v, (int, float)) or not (1.0 <= float(v) <= 5000.0):
                    self._send_json(400, {"ok": False, "error": "rated_tdp_watts must be null or 1..5000"})
                    return
                else:
                    persisted["rated_tdp_watts"] = float(v)

            if "rpc_url" in payload:
                v = payload["rpc_url"]
                if not isinstance(v, str):
                    self._send_json(400, {"ok": False, "error": "rpc_url must be a string"})
                    return
                s = v.strip()
                if s == "":
                    persisted["rpc_url"] = ""
                else:
                    try:
                        parsed_rpc = urlparse(s)
                        rpc_port = parsed_rpc.port
                    except ValueError:
                        self._send_json(400, {"ok": False, "error": "invalid loopback rpc_url"})
                        return
                    rpc_host = (parsed_rpc.hostname or "").lower()
                    if (
                        parsed_rpc.scheme != "http"
                        or rpc_host not in {"127.0.0.1", "localhost", "::1"}
                        or parsed_rpc.username is not None
                        or parsed_rpc.password is not None
                        or parsed_rpc.query != ""
                        or parsed_rpc.fragment != ""
                        or parsed_rpc.params != ""
                        or parsed_rpc.path not in ("", "/")
                        or (rpc_port is not None and not (1 <= rpc_port <= 65535))
                    ):
                        self._send_json(
                            400,
                            {
                                "ok": False,
                                "error": "rpc_url must be empty or plain http:// loopback URL (127.0.0.1, localhost, [::1])",
                            },
                        )
                        return
                    persisted["rpc_url"] = s

            if "node_data_dir" in payload:
                v = payload["node_data_dir"]
                if not isinstance(v, str):
                    self._send_json(400, {"ok": False, "error": "node_data_dir must be a string"})
                    return
                s = v.strip()
                if len(s) > 256 or any(ch in s for ch in ("\x00", "\r", "\n")) or ".." in Path(s).parts:
                    self._send_json(400, {"ok": False, "error": "invalid node_data_dir"})
                    return
                persisted["node_data_dir"] = s

            if "watch_only_addresses" in persisted:
                cfg.watch_only_addresses = persisted["watch_only_addresses"]
                cfg.watch_only_enabled = bool(cfg.watch_only_addresses) or cfg.watch_only_enabled
            if "watch_only_mask_addresses" in persisted:
                cfg.watch_only_mask_addresses = persisted["watch_only_mask_addresses"]
            if "pool_miner_api_enabled" in persisted:
                cfg.collector_pool_miner_api_enabled = persisted["pool_miner_api_enabled"]
            if "pool_api_url" in persisted:
                cfg.collector_pool_api_url = persisted["pool_api_url"]
            if "external_apis" in persisted:
                cfg.collector_external_apis = persisted["external_apis"]
            if "window_start_hour" in persisted:
                cfg.collector_window_start_hour = persisted["window_start_hour"]
            if "window_end_hour" in persisted:
                cfg.collector_window_end_hour = persisted["window_end_hour"]
            if "rated_tdp_watts" in persisted:
                cfg.collector_rated_tdp_watts = persisted["rated_tdp_watts"]
            if "rpc_url" in persisted:
                cfg.collector_rpc_url = persisted["rpc_url"]
            if "node_data_dir" in persisted:
                cfg.collector_node_data_dir = (
                    Path(persisted["node_data_dir"]) if persisted["node_data_dir"] else None
                )

            did_persist = False
            if self.server.config_path is not None and persisted:
                try:
                    update_toml_settings(self.server.config_path, persisted)
                    did_persist = True
                except Exception:
                    self._send_json(500, {"ok": False, "error": "failed to write config file"})
                    return

            self._send_json(200, {"ok": True, "persisted": did_persist})
            return

        if route == "/api/v1/refresh":
            if not self._check_same_origin():
                return
            if not self._require_auth():
                return
            if not self._enforce_rate_limit(self.server.refresh_limiter):
                return
            if cfg.deploy_target != "local":
                # Umbrel/start9/vps: collection happens on the collector host; a local
                # collect here would scrape the container itself into a phantom rig.
                self._send_json(200, {"ok": True, "collected": False, "mode": "push-only"})
                return
            if not self.server._refresh_lock.acquire(blocking=False):
                self._send_json(200, {"ok": True, "collected": False, "busy": True})
                return
            try:
                rec = collect_once(collector_target_from_config(cfg))
                append_jsonl(cfg.log_dir, rec)
            except Exception:
                self._send_json(502, {"ok": False, "error": "collection failed"})
                return
            finally:
                self.server._refresh_lock.release()
            self._send_json(
                200,
                {
                    "ok": True,
                    "collected": True,
                    "collected_at": rec.get("collected_at"),
                },
            )
            return

        self._send_json(404, {"ok": False, "error": "not found"})


def create_server(
    config: Config, config_path: Path | None = None
) -> ScrupleOSHTTPServer:
    """Create a configured ScrupleOS HTTP server instance."""
    return ScrupleOSHTTPServer((config.bind, config.port), config, config_path=config_path)
