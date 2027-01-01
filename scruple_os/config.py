"""Configuration loading and fail-closed validation for ScrupleOS."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import socket
import tomllib
from urllib.parse import urlparse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .collector import DEFAULT_MINER_UNITS, CollectorTarget
from .crypto import is_valid_scruple_address, npub_to_hex, validate_rig_id

VALID_MODES = ("local", "server")
VALID_DEPLOY_TARGETS = ("local", "umbrel", "start9", "vps")
VALID_AUTH_MODES = ("none", "nostr")
VALID_TRANSPORTS = ("local", "ssh", "pool-only")
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
DEFAULT_NIP46_RELAYS = [
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://offchain.pub",
]
_NIP46_RELAY_RE = re.compile(
    r"^(wss|ws)://[A-Za-z0-9._:\[\]-]+(?:/[A-Za-z0-9._~:/?#\[\]@!$&()*+=-]*)?$"
)


class ConfigError(ValueError):
    """Raised when configuration is invalid or violates fail-closed rules."""


def normalize_base_path(raw: str) -> str:
    """Normalize URL base path to '/' or '/subpath' without trailing slash."""
    s = (raw or "/").strip()
    if not s:
        return "/"
    if not s.startswith("/"):
        s = "/" + s
    if len(s) > 1:
        s = s.rstrip("/")
    return s or "/"


def _default_log_dir() -> Path:
    data_logs = Path("./data/logs")
    if data_logs.exists():
        return data_logs.resolve()
    local_logs = Path("./logs")
    if local_logs.exists():
        return local_logs.resolve()
    return data_logs.resolve()


def _default_rig_id() -> str:
    raw = socket.gethostname().split(".")[0].strip() or "local"
    try:
        return validate_rig_id(raw)
    except ValueError:
        return "local"


def _parse_bool(val: Any, field_name: str) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        v = val.strip().lower()
        if v in ("1", "true", "yes", "on"):
            return True
        if v in ("0", "false", "no", "off"):
            return False
    raise ConfigError(f"Invalid boolean for {field_name}: {val!r}")


def _parse_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [item.strip() for item in val.split(",") if item.strip()]
    if isinstance(val, (list, tuple)):
        return [str(item).strip() for item in val if str(item).strip()]
    raise ConfigError(f"Expected list or comma-separated string, got {type(val).__name__}")


def _parse_rig_tokens(val: Any) -> dict[str, str]:
    if val is None:
        return {}
    if isinstance(val, Mapping):
        return {str(k).strip(): str(v).strip() for k, v in val.items() if str(k).strip()}
    if isinstance(val, str):
        out: dict[str, str] = {}
        for item in val.split(","):
            item = item.strip()
            if not item:
                continue
            if ":" not in item:
                raise ConfigError("rig_tokens entries must be formatted as rig_id:token")
            rid, _, tok = item.partition(":")
            out[rid.strip()] = tok.strip()
        return out
    raise ConfigError(f"Invalid rig_tokens type: {type(val).__name__}")


def _load_tokens_file(path: Path) -> dict[str, str]:
    if not path.exists():
        raise ConfigError(f"ingest_tokens_file not found: {path}")
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(raw)
    else:
        data = tomllib.loads(raw)
    if not isinstance(data, dict):
        raise ConfigError("ingest_tokens_file must contain a mapping of rig_id -> token")
    if "rig_tokens" in data and isinstance(data["rig_tokens"], dict):
        data = data["rig_tokens"]
    return _parse_rig_tokens(data)


def load_ingest_tokens_file(path: Path) -> dict[str, str]:
    """Load a rig tokens TOML/JSON file; missing file returns {} (enables later hot-create)."""
    try:
        return _load_tokens_file(path)
    except ConfigError as exc:
        if "not found" in str(exc):
            return {}
        raise


def validate_ingest_tokens(raw_tokens: Mapping[str, Any]) -> dict[str, str]:
    """Validate rig_id -> token mapping (rig id syntax + token length >= 32)."""
    validated: dict[str, str] = {}
    for rid, tok in (raw_tokens or {}).items():
        try:
            clean_rid = validate_rig_id(rid)
        except ValueError as exc:
            raise ConfigError(f"Invalid ingest rig_id {rid!r}: {exc}") from exc
        if not isinstance(tok, str) or len(tok) < 32:
            raise ConfigError(
                f"Ingest token for rig {clean_rid!r} must be at least 32 characters"
            )
        validated[clean_rid] = tok
    return validated


def _read_secret_file_text(path: Path, label: str) -> str:
    if not path.exists():
        raise ConfigError(f"{label} not found: {path}")
    return path.read_text(encoding="utf-8").strip()


@dataclass(slots=True)
class Config:
    mode: str = "local"
    deploy_target: str = "local"
    bind: str = "127.0.0.1"
    port: int = 8787
    base_path: str = "/"
    behind_tls: bool = False
    unsafe_lan_no_auth: bool = False
    trust_proxy_headers: bool = False
    auth_rate_limit_per_min: int = 10
    ingest_rate_limit_per_min: int = 30

    log_dir: Path = field(default_factory=_default_log_dir)
    stale_after_secs: int = 300
    max_history_hours: float = 720.0
    log_retention_days: int = 30

    auth_mode: str = ""
    allowed_npubs: list[str] = field(default_factory=list)
    allowed_pubkeys_hex: set[str] = field(default_factory=set)
    expected_url: str = ""
    session_ttl_secs: int = 14400
    challenge_ttl_secs: int = 120
    max_event_age_secs: int = 60
    nip46_enabled: bool = False
    nip46_relays: list[str] = field(default_factory=lambda: list(DEFAULT_NIP46_RELAYS))

    watch_only_enabled: bool = True
    watch_only_mask_addresses: bool = True
    watch_only_addresses: list[str] = field(default_factory=list)
    watch_only_labels: list[str] = field(default_factory=list)
    collector_richlist_addresses: list[str] = field(default_factory=list)
    richlist_extra_addresses: list[str] = field(default_factory=list)
    richlist_labels: list[str] = field(default_factory=list)
    private_wallets_enabled: bool = False
    private_wallets_token_hash: str = ""
    private_wallets_addresses: list[str] = field(default_factory=list)
    private_wallets_labels: list[str] = field(default_factory=list)
    private_wallets_store: str = "memory"

    ingest_enabled: bool = False
    ingest_rig_tokens: dict[str, str] = field(default_factory=dict)
    ingest_tokens_file: Path | None = None
    ingest_max_skew_secs: int = 60
    ingest_max_body_bytes: int = 65536

    metrics_enabled: bool = True
    metrics_scrape_token: str = ""
    metrics_scrape_token_file: Path | None = None

    collector_rig_id: str = field(default_factory=_default_rig_id)
    collector_transport: str = "local"
    collector_ssh_host: str = ""
    collector_rpc_url: str = "http://127.0.0.1:18332"
    collector_node_data_dir: Path | None = None
    collector_rpc_cookie_file: Path | None = None
    collector_expected_hugepages: int = 0
    collector_expected_governor: str = ""
    collector_window_start_hour: int = 0
    collector_window_end_hour: int = 24
    collector_rated_tdp_watts: float | None = None
    collector_external_apis: bool = False
    collector_pool_api_url: str = "https://scruple.eu/api/v1/stats"
    chain_board_url: str = "https://scruple.hashboards.com/api/snapshot"
    richlist_url: str = "https://richlist.hashboards.com/data/richlist.json"
    vps_unmask_addresses: bool = False
    ingest_static_rig_tokens: dict[str, str] = field(default_factory=dict)
    collector_pool_miner_api_enabled: bool = False
    collector_extra_pool_urls: list[str] = field(default_factory=list)
    collector_miner_units: list[str] = field(default_factory=lambda: list(DEFAULT_MINER_UNITS))
    collector_push_url: str = ""
    collector_push_token: str = ""
    collector_push_token_file: Path | None = None
    collector_push_logkey_file: Path | None = None
    collector_allow_insecure_http_push: bool = False

    @property
    def is_loopback(self) -> bool:
        return self.bind.strip().lower() in LOOPBACK_HOSTS

    @property
    def auth_required(self) -> bool:
        return self.auth_mode == "nostr"

    def api_path(self, suffix: str) -> str:
        clean = suffix if suffix.startswith("/") else "/" + suffix
        if self.base_path == "/":
            return clean
        return f"{self.base_path}{clean}"

    def cookie_path(self) -> str:
        if self.base_path == "/":
            return "/"
        return f"{self.base_path}/"


_PRIVATE_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def validate_upstream_url(url: str, label: str) -> str:
    """Validate an upstream API URL with SSRF-safe rules.

    https is always allowed (hostname required). http is allowed ONLY for literal
    loopback/RFC1918 IP addresses (never hostnames, DNS-rebind safe); link-local and
    metadata ranges are always blocked regardless of scheme.
    """
    cleaned = str(url or "").strip()
    if not cleaned:
        raise ConfigError(f"{label} cannot be empty")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ConfigError(f"{label} must use https (or http for a private/loopback IP literal)")
    if not parsed.hostname:
        raise ConfigError(f"{label} must include a host")
    if parsed.username or parsed.password:
        raise ConfigError(f"{label} must not include credentials")
    host = parsed.hostname.strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        # Block link-local/metadata/unspecified/multicast/reserved on every scheme.
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            raise ConfigError(f"{label} host is not allowed (link-local/metadata/reserved)")
    if parsed.scheme == "http":
        if ip is None:
            raise ConfigError(f"{label} may use http only with a literal loopback/RFC1918 IP address")
        if ip.version == 4 and not (ip.is_loopback or any(ip in n for n in _PRIVATE_V4_NETS)):
            raise ConfigError(f"{label} may use http only for loopback/RFC1918 addresses")
        if ip.version == 6 and not ip.is_loopback:
            raise ConfigError(f"{label} may use http only for loopback/RFC1918 addresses")
    return cleaned


def validate_config(cfg: Config) -> Config:
    """Validate and normalize a Config instance, failing closed on security gaps."""
    cfg.mode = cfg.mode.strip().lower()
    if cfg.mode not in VALID_MODES:
        raise ConfigError(f"server.mode must be one of {VALID_MODES}, got {cfg.mode!r}")

    cfg.deploy_target = cfg.deploy_target.strip().lower()
    if cfg.deploy_target not in VALID_DEPLOY_TARGETS:
        raise ConfigError(
            f"server.deploy_target must be one of {VALID_DEPLOY_TARGETS}, got {cfg.deploy_target!r}"
        )

    cfg.bind = cfg.bind.strip()
    if not cfg.bind:
        raise ConfigError("server.bind cannot be empty")

    if not (0 <= int(cfg.port) <= 65535):
        raise ConfigError(f"server.port must be in 0..65535, got {cfg.port}")
    cfg.port = int(cfg.port)

    cfg.base_path = normalize_base_path(cfg.base_path)

    if int(cfg.auth_rate_limit_per_min) < 1:
        raise ConfigError("server.auth_rate_limit_per_min must be >= 1")
    if int(cfg.ingest_rate_limit_per_min) < 1:
        raise ConfigError("server.ingest_rate_limit_per_min must be >= 1")

    if not cfg.auth_mode:
        cfg.auth_mode = "nostr" if cfg.mode == "server" else "none"
    cfg.auth_mode = cfg.auth_mode.strip().lower()
    if cfg.auth_mode not in VALID_AUTH_MODES:
        raise ConfigError(
            f"auth.mode must be one of {VALID_AUTH_MODES}, got {cfg.auth_mode!r}"
        )

    if cfg.mode == "server" and cfg.auth_mode != "nostr":
        raise ConfigError("server mode requires auth.mode = 'nostr'")

    if not cfg.is_loopback and cfg.auth_mode == "none" and not cfg.unsafe_lan_no_auth:
        raise ConfigError(
            f"Refusing to bind non-loopback address {cfg.bind!r} without Nostr auth. "
            "Enable auth.mode='nostr' or pass --unsafe-lan-no-auth explicitly."
        )

    if cfg.stale_after_secs < 10:
        raise ConfigError("storage.stale_after_secs must be >= 10")
    if cfg.max_history_hours <= 0 or cfg.max_history_hours > 8760:
        raise ConfigError("storage.max_history_hours must be in (0, 8760]")
    if int(cfg.log_retention_days) < 0 or int(cfg.log_retention_days) > 3650:
        raise ConfigError("storage.log_retention_days must be in 0..3650 (0 disables)")

    if not (60 <= int(cfg.session_ttl_secs) <= 86400):
        raise ConfigError("auth.session_ttl_secs must be between 60 and 86400")
    if not (15 <= int(cfg.challenge_ttl_secs) <= 600):
        raise ConfigError("auth.challenge_ttl_secs must be between 15 and 600")
    if not (10 <= int(cfg.max_event_age_secs) <= 300):
        raise ConfigError("auth.max_event_age_secs must be between 10 and 300")

    hex_keys: set[str] = set()
    for raw_key in cfg.allowed_npubs:
        try:
            hex_keys.add(npub_to_hex(raw_key))
        except ValueError as exc:
            raise ConfigError(f"Invalid entry in allowed_npubs: {exc}") from exc
    cfg.allowed_pubkeys_hex = hex_keys

    if cfg.auth_mode == "nostr" and not cfg.allowed_pubkeys_hex:
        raise ConfigError(
            "auth.mode = 'nostr' requires at least one valid npub/hex pubkey in allowed_npubs"
        )

    if cfg.auth_mode == "nostr" and not str(cfg.expected_url or "").strip():
        raise ConfigError("auth.mode = 'nostr' requires auth.expected_url")

    clean_relays: list[str] = []
    for relay in cfg.nip46_relays:
        r = relay.strip()
        if not r or any(ch.isspace() or ch in ";'\"" for ch in r) or not _NIP46_RELAY_RE.match(r):
            raise ConfigError(f"Invalid NIP-46 relay URL: {relay!r}")
        if r not in clean_relays:
            clean_relays.append(r)
    cfg.nip46_relays = clean_relays
    if cfg.nip46_enabled and not cfg.nip46_relays:
        raise ConfigError("auth.nip46_enabled = true requires at least one valid relay in auth.nip46_relays")

    for addr in cfg.watch_only_addresses:
        if not is_valid_scruple_address(addr):
            raise ConfigError(f"Invalid watch-only Scruple address: {addr!r}")

    for addr in cfg.private_wallets_addresses:
        if not is_valid_scruple_address(addr):
            raise ConfigError(f"Invalid private wallet Scruple address: {addr!r}")
    cfg.private_wallets_token_hash = (cfg.private_wallets_token_hash or "").strip().lower()
    if cfg.private_wallets_token_hash and not re.fullmatch(r"[0-9a-f]{64}", cfg.private_wallets_token_hash):
        raise ConfigError("private_wallets.token_hash must be a 64-char hex SHA-256 hash")
    if cfg.private_wallets_store not in ("memory", "disk"):
        raise ConfigError("private_wallets.store must be 'memory' or 'disk'")
    if cfg.private_wallets_enabled and cfg.unsafe_lan_no_auth and cfg.auth_mode != "nostr":
        if not cfg.private_wallets_token_hash:
            raise ConfigError("private_wallets enabled on unauthenticated LAN requires a private page token (SCRUPLE_OS_PRIVATE_PAGE_TOKEN)")

    cfg.collector_pool_api_url = validate_upstream_url(cfg.collector_pool_api_url, "collector.pool_api_url")
    cfg.collector_extra_pool_urls = [
        validate_upstream_url(u, f"collector.extra_pool_urls[{i}]")
        for i, u in enumerate(cfg.collector_extra_pool_urls)
    ]
    cfg.chain_board_url = validate_upstream_url(cfg.chain_board_url, "server.chain_board_url")
    cfg.richlist_url = validate_upstream_url(cfg.richlist_url, "server.richlist_url")
    if cfg.vps_unmask_addresses:
        if cfg.deploy_target != "vps":
            raise ConfigError("server.vps_unmask_addresses is only valid when deploy_target = 'vps'")
        if cfg.auth_mode != "nostr":
            raise ConfigError("server.vps_unmask_addresses requires auth.mode = 'nostr'")

    static_tokens = dict(cfg.ingest_static_rig_tokens) if cfg.ingest_static_rig_tokens else dict(cfg.ingest_rig_tokens)
    cfg.ingest_static_rig_tokens = static_tokens
    file_tokens: dict[str, str] = {}
    if cfg.ingest_tokens_file is not None:
        try:
            file_tokens = _load_tokens_file(cfg.ingest_tokens_file)
        except ConfigError as exc:
            if "not found" not in str(exc):
                raise
            file_tokens = {}
    merged = dict(file_tokens)
    merged.update(static_tokens)
    cfg.ingest_rig_tokens = merged

    cfg.ingest_rig_tokens = validate_ingest_tokens(cfg.ingest_rig_tokens)

    if cfg.ingest_enabled and not cfg.ingest_rig_tokens and cfg.deploy_target == "vps":
        raise ConfigError(
            "ingest.enabled = true requires at least one entry in ingest.rig_tokens (vps deployment)"
        )
    if not (10 <= int(cfg.ingest_max_skew_secs) <= 300):
        raise ConfigError("ingest.max_skew_secs must be between 10 and 300")
    if not (1024 <= int(cfg.ingest_max_body_bytes) <= 1_048_576):
        raise ConfigError("ingest.max_body_bytes must be between 1024 and 1048576")

    if cfg.metrics_scrape_token_file is not None and not cfg.metrics_scrape_token:
        cfg.metrics_scrape_token = _read_secret_file_text(
            cfg.metrics_scrape_token_file, "metrics.scrape_token_file"
        )
    if cfg.metrics_scrape_token and len(cfg.metrics_scrape_token) < 32:
        raise ConfigError("metrics.scrape_token must be at least 32 characters")

    if cfg.collector_push_token_file is not None and not cfg.collector_push_token:
        cfg.collector_push_token = _read_secret_file_text(
            cfg.collector_push_token_file, "collector.push_token_file"
        )

    try:
        cfg.collector_rig_id = validate_rig_id(cfg.collector_rig_id)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc

    cfg.collector_transport = cfg.collector_transport.strip().lower()
    if cfg.collector_transport not in VALID_TRANSPORTS:
        raise ConfigError(
            f"collector.transport must be one of {VALID_TRANSPORTS}, got {cfg.collector_transport!r}"
        )
    if cfg.collector_ssh_host.strip():
        clean_ssh = cfg.collector_ssh_host.strip()
        if clean_ssh.startswith("-") or not re.match(r"^[A-Za-z0-9@._:\[\]-]+$", clean_ssh):
            raise ConfigError("Invalid collector.ssh_host")
        cfg.collector_ssh_host = clean_ssh
    if cfg.collector_transport == "ssh" and not cfg.collector_ssh_host.strip():
        raise ConfigError("collector.ssh_host is required when collector.transport = 'ssh'")
    if cfg.collector_transport == "local":
        if cfg.collector_node_data_dir is not None:
            cfg.collector_node_data_dir = cfg.collector_node_data_dir.expanduser()
        if cfg.collector_rpc_cookie_file is not None:
            cfg.collector_rpc_cookie_file = cfg.collector_rpc_cookie_file.expanduser()
    if not (0 <= int(cfg.collector_window_start_hour) <= 23):
        raise ConfigError("collector.window_start_hour must be in 0..23")
    if not (1 <= int(cfg.collector_window_end_hour) <= 24):
        raise ConfigError("collector.window_end_hour must be in 1..24")

    return cfg


def collector_target_from_config(cfg: Config) -> CollectorTarget:
    """Create a CollectorTarget from validated Config."""
    return CollectorTarget(
        rig_id=cfg.collector_rig_id,
        transport=cfg.collector_transport,
        ssh_host=cfg.collector_ssh_host,
        rpc_url=cfg.collector_rpc_url,
        node_data_dir=cfg.collector_node_data_dir,
        rpc_cookie_file=cfg.collector_rpc_cookie_file,
        expected_hugepages=cfg.collector_expected_hugepages,
        expected_governor=cfg.collector_expected_governor,
        window_start_hour=cfg.collector_window_start_hour,
        window_end_hour=cfg.collector_window_end_hour,
        rated_tdp_watts=cfg.collector_rated_tdp_watts,
        external_apis=cfg.collector_external_apis,
        pool_api_url=cfg.collector_pool_api_url,
        pool_miner_api_enabled=cfg.collector_pool_miner_api_enabled,
        extra_pool_urls=list(cfg.collector_extra_pool_urls),
        miner_units=list(cfg.collector_miner_units),
        watch_only_addresses=list(cfg.watch_only_addresses) if cfg.watch_only_enabled else [],
        mask_addresses=cfg.watch_only_mask_addresses,
        richlist_addresses=list(cfg.collector_richlist_addresses),
        log_dir=cfg.log_dir,
    )


def _toml_literal(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("TOML float must be finite")
        return str(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, list):
        return "[" + ", ".join(_toml_literal(str(item)) for item in val) + "]"
    raise ValueError(f"Unsupported TOML setting value type: {type(val).__name__}")


_SETTINGS_TOML_MAP: dict[str, tuple[str, str]] = {
    "watch_only_addresses": ("watch_only", "addresses"),
    "watch_only_mask_addresses": ("watch_only", "mask_addresses"),
    "pool_miner_api_enabled": ("collector", "pool_miner_api_enabled"),
    "pool_api_url": ("collector", "pool_api_url"),
    "external_apis": ("collector", "external_apis"),
    "window_start_hour": ("collector", "window_start_hour"),
    "window_end_hour": ("collector", "window_end_hour"),
    "rated_tdp_watts": ("collector", "rated_tdp_watts"),
    "rpc_url": ("collector", "rpc_url"),
    "node_data_dir": ("collector", "node_data_dir"),
}


def update_toml_settings(config_path: Path, updates: Mapping[str, Any]) -> None:
    """Atomically update allowlisted dashboard settings inside a TOML config file."""
    pending: dict[str, dict[str, Any]] = {}
    for key, val in updates.items():
        if key not in _SETTINGS_TOML_MAP:
            raise ValueError(f"Setting key {key!r} is not editable via dashboard")
        section, toml_key = _SETTINGS_TOML_MAP[key]
        pending.setdefault(section, {})[toml_key] = val

    existing_lines: list[str] = []
    mode = 0o600
    if config_path.exists():
        mode = config_path.stat().st_mode & 0o777
        existing_lines = config_path.read_text(encoding="utf-8").splitlines()

    out_lines: list[str] = []
    current_section: str | None = None
    written: dict[str, set[str]] = {}
    skip_until_bracket = False

    def _flush_section(sec: str | None) -> None:
        if not sec or sec not in pending:
            return
        done = written.setdefault(sec, set())
        for k, v in pending[sec].items():
            if k not in done and v is not None:
                out_lines.append(f"{k} = {_toml_literal(v)}")
                done.add(k)

    for line in existing_lines:
        if skip_until_bracket:
            if "]" in line:
                skip_until_bracket = False
            continue
        sec_m = re.match(r"^\s*\[([A-Za-z0-9_.-]+)\]\s*(?:#.*)?$", line)
        if sec_m:
            _flush_section(current_section)
            current_section = sec_m.group(1)
            out_lines.append(line)
            continue
        if current_section and current_section in pending:
            matched_key: str | None = None
            for k in pending[current_section]:
                if re.match(rf"^\s*{re.escape(k)}\s*=", line):
                    matched_key = k
                    break
            if matched_key is not None:
                val = pending[current_section][matched_key]
                written.setdefault(current_section, set()).add(matched_key)
                if "[" in line and "]" not in line.split("=", 1)[1]:
                    skip_until_bracket = True
                if val is not None:
                    out_lines.append(f"{matched_key} = {_toml_literal(val)}")
                continue
        out_lines.append(line)

    _flush_section(current_section)
    for sec, kv in pending.items():
        done = written.get(sec, set())
        remaining = [(k, v) for k, v in kv.items() if k not in done and v is not None]
        if remaining:
            if out_lines and out_lines[-1].strip():
                out_lines.append("")
            out_lines.append(f"[{sec}]")
            for k, v in remaining:
                out_lines.append(f"{k} = {_toml_literal(v)}")

    rendered = "\n".join(out_lines).rstrip() + "\n"
    tomllib.loads(rendered)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = config_path.with_suffix(config_path.suffix + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    os.replace(tmp_path, config_path)


def load_config(
    config_path: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    overrides: Mapping[str, Any] | None = None,
) -> Config:
    """Load configuration with precedence: defaults < TOML < env < CLI overrides."""
    environ = os.environ if env is None else env
    cfg = Config()

    chosen_path = config_path or environ.get("SCRUPLE_OS_CONFIG")
    if chosen_path:
        p = Path(chosen_path).expanduser()
        if not p.exists():
            raise ConfigError(f"Config file not found: {p}")
        try:
            data = tomllib.loads(p.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Invalid TOML in {p}: {exc}") from exc

        srv = data.get("server", {})
        if "mode" in srv:
            cfg.mode = str(srv["mode"])
        if "deploy_target" in srv:
            cfg.deploy_target = str(srv["deploy_target"])
        if "bind" in srv:
            cfg.bind = str(srv["bind"])
        if "port" in srv:
            cfg.port = int(srv["port"])
        if "base_path" in srv:
            cfg.base_path = str(srv["base_path"])
        if "behind_tls" in srv:
            cfg.behind_tls = _parse_bool(srv["behind_tls"], "server.behind_tls")
        if "unsafe_lan_no_auth" in srv:
            cfg.unsafe_lan_no_auth = _parse_bool(
                srv["unsafe_lan_no_auth"], "server.unsafe_lan_no_auth"
            )
        if "chain_board_url" in srv:
            cfg.chain_board_url = str(srv["chain_board_url"]).strip()
        if "richlist_url" in srv:
            cfg.richlist_url = str(srv["richlist_url"]).strip()
        if "vps_unmask_addresses" in srv:
            cfg.vps_unmask_addresses = _parse_bool(
                srv["vps_unmask_addresses"], "server.vps_unmask_addresses"
            )
        if "trust_proxy_headers" in srv:
            cfg.trust_proxy_headers = _parse_bool(
                srv["trust_proxy_headers"], "server.trust_proxy_headers"
            )
        if "auth_rate_limit_per_min" in srv:
            cfg.auth_rate_limit_per_min = int(srv["auth_rate_limit_per_min"])
        if "ingest_rate_limit_per_min" in srv:
            cfg.ingest_rate_limit_per_min = int(srv["ingest_rate_limit_per_min"])

        stg = data.get("storage", {})
        if stg.get("log_dir"):
            cfg.log_dir = Path(str(stg["log_dir"])).expanduser()
        if "stale_after_secs" in stg:
            cfg.stale_after_secs = int(stg["stale_after_secs"])
        if "max_history_hours" in stg:
            cfg.max_history_hours = float(stg["max_history_hours"])
        if "log_retention_days" in stg:
            cfg.log_retention_days = int(stg["log_retention_days"])

        auth = data.get("auth", {})
        if "mode" in auth and str(auth["mode"]).strip():
            cfg.auth_mode = str(auth["mode"])
        if "allowed_npubs" in auth:
            cfg.allowed_npubs = _parse_str_list(auth["allowed_npubs"])
        if "expected_url" in auth:
            cfg.expected_url = str(auth["expected_url"]).strip()
        if "session_ttl_secs" in auth:
            cfg.session_ttl_secs = int(auth["session_ttl_secs"])
        if "challenge_ttl_secs" in auth:
            cfg.challenge_ttl_secs = int(auth["challenge_ttl_secs"])
        if "max_event_age_secs" in auth:
            cfg.max_event_age_secs = int(auth["max_event_age_secs"])
        if "nip46_enabled" in auth:
            cfg.nip46_enabled = _parse_bool(auth["nip46_enabled"], "auth.nip46_enabled")
        if "nip46_relays" in auth:
            cfg.nip46_relays = _parse_str_list(auth["nip46_relays"])

        wo = data.get("watch_only", {})
        if "enabled" in wo:
            cfg.watch_only_enabled = _parse_bool(wo["enabled"], "watch_only.enabled")
        if "mask_addresses" in wo:
            cfg.watch_only_mask_addresses = _parse_bool(
                wo["mask_addresses"], "watch_only.mask_addresses"
            )
        if "addresses" in wo:
            cfg.watch_only_addresses = _parse_str_list(wo["addresses"])
        if "labels" in wo:
            cfg.watch_only_labels = _parse_str_list(wo["labels"])

        pw = data.get("private_wallets", {})
        if isinstance(pw, dict):
            if "enabled" in pw:
                cfg.private_wallets_enabled = _parse_bool(pw["enabled"], "private_wallets.enabled")
            if "token_hash" in pw and str(pw["token_hash"]).strip():
                cfg.private_wallets_token_hash = str(pw["token_hash"]).strip().lower()
            if "token" in pw and str(pw["token"]).strip():
                cfg.private_wallets_token_hash = hashlib.sha256(str(pw["token"]).encode("utf-8")).hexdigest()
            if "addresses" in pw:
                cfg.private_wallets_addresses = _parse_str_list(pw["addresses"])
            if "labels" in pw:
                cfg.private_wallets_labels = _parse_str_list(pw["labels"])
            if "store" in pw:
                cfg.private_wallets_store = str(pw["store"]).strip().lower()

        ing = data.get("ingest", {})
        if "enabled" in ing:
            cfg.ingest_enabled = _parse_bool(ing["enabled"], "ingest.enabled")
        if "rig_tokens" in ing:
            cfg.ingest_rig_tokens = _parse_rig_tokens(ing["rig_tokens"])
        if ing.get("tokens_file"):
            cfg.ingest_tokens_file = Path(str(ing["tokens_file"])).expanduser()
        if "max_skew_secs" in ing:
            cfg.ingest_max_skew_secs = int(ing["max_skew_secs"])
        if "max_body_bytes" in ing:
            cfg.ingest_max_body_bytes = int(ing["max_body_bytes"])

        met = data.get("metrics", {})
        if "enabled" in met:
            cfg.metrics_enabled = _parse_bool(met["enabled"], "metrics.enabled")
        if "scrape_token" in met:
            cfg.metrics_scrape_token = str(met["scrape_token"]).strip()
        if met.get("scrape_token_file"):
            cfg.metrics_scrape_token_file = Path(str(met["scrape_token_file"])).expanduser()

        col = data.get("collector", {})
        if "richlist_addresses" in col:
            cfg.collector_richlist_addresses = _parse_str_list(col["richlist_addresses"])
        if col.get("rig_id"):
            cfg.collector_rig_id = str(col["rig_id"])
        if col.get("transport"):
            cfg.collector_transport = str(col["transport"])
        if "ssh_host" in col:
            cfg.collector_ssh_host = str(col["ssh_host"]).strip()
        if "rpc_url" in col:
            cfg.collector_rpc_url = str(col["rpc_url"]).strip()
        if col.get("node_data_dir"):
            cfg.collector_node_data_dir = Path(str(col["node_data_dir"]))
        if col.get("rpc_cookie_file"):
            cfg.collector_rpc_cookie_file = Path(str(col["rpc_cookie_file"]))
        if "expected_hugepages" in col:
            cfg.collector_expected_hugepages = int(col["expected_hugepages"])
        if "expected_governor" in col:
            cfg.collector_expected_governor = str(col["expected_governor"]).strip()
        if "window_start_hour" in col:
            cfg.collector_window_start_hour = int(col["window_start_hour"])
        if "window_end_hour" in col:
            cfg.collector_window_end_hour = int(col["window_end_hour"])
        if "rated_tdp_watts" in col and col["rated_tdp_watts"] is not None:
            cfg.collector_rated_tdp_watts = float(col["rated_tdp_watts"])
        if "external_apis" in col:
            cfg.collector_external_apis = _parse_bool(
                col["external_apis"], "collector.external_apis"
            )
        if "pool_api_url" in col:
            cfg.collector_pool_api_url = str(col["pool_api_url"]).strip()
        if "pool_miner_api_enabled" in col:
            cfg.collector_pool_miner_api_enabled = _parse_bool(
                col["pool_miner_api_enabled"], "collector.pool_miner_api_enabled"
            )
        if "extra_pool_urls" in col:
            cfg.collector_extra_pool_urls = _parse_str_list(col["extra_pool_urls"])
        if "miner_units" in col:
            cfg.collector_miner_units = _parse_str_list(col["miner_units"])
        if "push_url" in col:
            cfg.collector_push_url = str(col["push_url"]).strip()
        if "push_token" in col:
            cfg.collector_push_token = str(col["push_token"]).strip()
        if col.get("push_token_file"):
            cfg.collector_push_token_file = Path(str(col["push_token_file"])).expanduser()
        if col.get("push_logkey_file"):
            cfg.collector_push_logkey_file = Path(str(col["push_logkey_file"])).expanduser()
        if "allow_insecure_http_push" in col:
            cfg.collector_allow_insecure_http_push = _parse_bool(
                col["allow_insecure_http_push"], "collector.allow_insecure_http_push"
            )

    env_map = {
        "SCRUPLE_OS_MODE": ("mode", str),
        "SCRUPLE_OS_DEPLOY_TARGET": ("deploy_target", str),
        "SCRUPLE_OS_BIND": ("bind", str),
        "SCRUPLE_OS_PORT": ("port", int),
        "SCRUPLE_OS_BASE_PATH": ("base_path", str),
        "SCRUPLE_OS_BEHIND_TLS": ("behind_tls", lambda v: _parse_bool(v, "SCRUPLE_OS_BEHIND_TLS")),
        "SCRUPLE_OS_UNSAFE_LAN_NO_AUTH": (
            "unsafe_lan_no_auth",
            lambda v: _parse_bool(v, "SCRUPLE_OS_UNSAFE_LAN_NO_AUTH"),
        ),
        "SCRUPLE_OS_TRUST_PROXY_HEADERS": (
            "trust_proxy_headers",
            lambda v: _parse_bool(v, "SCRUPLE_OS_TRUST_PROXY_HEADERS"),
        ),
        "SCRUPLE_OS_AUTH_RATE_LIMIT": ("auth_rate_limit_per_min", int),
        "SCRUPLE_OS_INGEST_RATE_LIMIT": ("ingest_rate_limit_per_min", int),
        "SCRUPLE_OS_LOG_DIR": ("log_dir", lambda v: Path(v).expanduser()),
        "SCRUPLE_OS_STALE_AFTER_SECS": ("stale_after_secs", int),
        "SCRUPLE_OS_MAX_HISTORY_HOURS": ("max_history_hours", float),
        "SCRUPLE_OS_LOG_RETENTION_DAYS": ("log_retention_days", int),
        "SCRUPLE_OS_AUTH_MODE": ("auth_mode", str),
        "SCRUPLE_OS_ALLOWED_NPUBS": ("allowed_npubs", _parse_str_list),
        "SCRUPLE_OS_EXPECTED_URL": ("expected_url", lambda v: str(v).strip()),
        "SCRUPLE_OS_SESSION_TTL_SECS": ("session_ttl_secs", int),
        "SCRUPLE_OS_CHALLENGE_TTL_SECS": ("challenge_ttl_secs", int),
        "SCRUPLE_OS_MAX_EVENT_AGE_SECS": ("max_event_age_secs", int),
        "SCRUPLE_OS_NIP46_ENABLED": (
            "nip46_enabled",
            lambda v: _parse_bool(v, "SCRUPLE_OS_NIP46_ENABLED"),
        ),
        "SCRUPLE_OS_NIP46_RELAYS": ("nip46_relays", _parse_str_list),
        "SCRUPLE_OS_WATCH_ONLY_ENABLED": (
            "watch_only_enabled",
            lambda v: _parse_bool(v, "SCRUPLE_OS_WATCH_ONLY_ENABLED"),
        ),
        "SCRUPLE_OS_WATCH_ONLY_MASK": (
            "watch_only_mask_addresses",
            lambda v: _parse_bool(v, "SCRUPLE_OS_WATCH_ONLY_MASK"),
        ),
        "SCRUPLE_OS_WATCH_ONLY_ADDRESSES": ("watch_only_addresses", _parse_str_list),
        "SCRUPLE_OS_WATCH_ONLY_LABELS": ("watch_only_labels", _parse_str_list),
        "SCRUPLE_OS_COLLECTOR_RICHLIST_ADDRESSES": ("collector_richlist_addresses", _parse_str_list),
        "SCRUPLE_OS_RICHLIST_EXTRA_ADDRESSES": ("richlist_extra_addresses", _parse_str_list),
        "SCRUPLE_OS_RICHLIST_LABELS": ("richlist_labels", _parse_str_list),
        "SCRUPLE_OS_PRIVATE_WALLETS_ENABLED": (
            "private_wallets_enabled",
            lambda v: _parse_bool(v, "SCRUPLE_OS_PRIVATE_WALLETS_ENABLED"),
        ),
        "SCRUPLE_OS_PRIVATE_PAGE_TOKEN": (
            "private_wallets_token_hash",
            lambda v: hashlib.sha256(v.encode("utf-8")).hexdigest() if v.strip() else "",
        ),
        "SCRUPLE_OS_PRIVATE_PAGE_TOKEN_HASH": (
            "private_wallets_token_hash",
            lambda v: v.strip().lower(),
        ),
        "SCRUPLE_OS_PRIVATE_WALLETS_ADDRESSES": ("private_wallets_addresses", _parse_str_list),
        "SCRUPLE_OS_PRIVATE_WALLETS_LABELS": ("private_wallets_labels", _parse_str_list),
        "SCRUPLE_OS_INGEST_ENABLED": (
            "ingest_enabled",
            lambda v: _parse_bool(v, "SCRUPLE_OS_INGEST_ENABLED"),
        ),
        "SCRUPLE_OS_INGEST_RIG_TOKENS": ("ingest_rig_tokens", _parse_rig_tokens),
        "SCRUPLE_OS_INGEST_TOKENS_FILE": ("ingest_tokens_file", lambda v: Path(v).expanduser()),
        "SCRUPLE_OS_METRICS_ENABLED": (
            "metrics_enabled",
            lambda v: _parse_bool(v, "SCRUPLE_OS_METRICS_ENABLED"),
        ),
        "SCRUPLE_OS_METRICS_SCRAPE_TOKEN": ("metrics_scrape_token", lambda v: str(v).strip()),
        "SCRUPLE_OS_METRICS_SCRAPE_TOKEN_FILE": (
            "metrics_scrape_token_file",
            lambda v: Path(v).expanduser(),
        ),
        "SCRUPLE_OS_COLLECTOR_RIG_ID": ("collector_rig_id", str),
        "SCRUPLE_OS_COLLECTOR_TRANSPORT": ("collector_transport", str),
        "SCRUPLE_OS_COLLECTOR_SSH_HOST": ("collector_ssh_host", lambda v: str(v).strip()),
        "SCRUPLE_OS_COLLECTOR_RPC_URL": ("collector_rpc_url", lambda v: str(v).strip()),
        "SCRUPLE_OS_COLLECTOR_NODE_DATA_DIR": (
            "collector_node_data_dir",
            lambda v: Path(v),
        ),
        "SCRUPLE_OS_COLLECTOR_RPC_COOKIE_FILE": (
            "collector_rpc_cookie_file",
            lambda v: Path(v),
        ),
        "SCRUPLE_OS_COLLECTOR_EXPECTED_HUGEPAGES": ("collector_expected_hugepages", int),
        "SCRUPLE_OS_COLLECTOR_EXPECTED_GOVERNOR": (
            "collector_expected_governor",
            lambda v: str(v).strip(),
        ),
        "SCRUPLE_OS_COLLECTOR_EXTERNAL_APIS": (
            "collector_external_apis",
            lambda v: _parse_bool(v, "SCRUPLE_OS_COLLECTOR_EXTERNAL_APIS"),
        ),
        "SCRUPLE_OS_COLLECTOR_POOL_MINER_API": (
            "collector_pool_miner_api_enabled",
            lambda v: _parse_bool(v, "SCRUPLE_OS_COLLECTOR_POOL_MINER_API"),
        ),
        "SCRUPLE_OS_POOL_API_URL": ("collector_pool_api_url", lambda v: str(v).strip()),
        "SCRUPLE_OS_CHAIN_BOARD_URL": ("chain_board_url", lambda v: str(v).strip()),
        "SCRUPLE_OS_RICHLIST_URL": ("richlist_url", lambda v: str(v).strip()),
        "SCRUPLE_OS_VPS_UNMASK_ADDRESSES": (
            "vps_unmask_addresses",
            lambda v: _parse_bool(v, "SCRUPLE_OS_VPS_UNMASK_ADDRESSES"),
        ),
        "SCRUPLE_OS_PUSH_URL": ("collector_push_url", lambda v: str(v).strip()),
        "SCRUPLE_OS_PUSH_TOKEN": ("collector_push_token", lambda v: str(v).strip()),
        "SCRUPLE_OS_PUSH_TOKEN_FILE": (
            "collector_push_token_file",
            lambda v: Path(v).expanduser(),
        ),
        "SCRUPLE_OS_ALLOW_INSECURE_HTTP_PUSH": (
            "collector_allow_insecure_http_push",
            lambda v: _parse_bool(v, "SCRUPLE_OS_ALLOW_INSECURE_HTTP_PUSH"),
        ),
    }
    for key, (attr, conv) in env_map.items():
        if key in environ and environ[key] != "":
            try:
                setattr(cfg, attr, conv(environ[key]))
            except (ValueError, ConfigError) as exc:
                raise ConfigError(f"Invalid environment variable {key}: {exc}") from exc

    if overrides:
        for attr, val in overrides.items():
            if val is None:
                continue
            if attr in (
                "log_dir",
                "ingest_tokens_file",
                "metrics_scrape_token_file",
                "collector_push_token_file",
                "collector_push_logkey_file",
            ) and not isinstance(val, Path):
                val = Path(str(val)).expanduser()
            elif attr in ("collector_node_data_dir", "collector_rpc_cookie_file") and not isinstance(val, Path):
                val = Path(str(val))
            elif attr in (
                "allowed_npubs",
                "watch_only_addresses",
                "watch_only_labels",
                "collector_richlist_addresses",
                "richlist_extra_addresses",
                "richlist_labels",
                "private_wallets_addresses",
                "private_wallets_labels",
                "collector_miner_units",
                "collector_extra_pool_urls",
                "nip46_relays",
            ):
                val = _parse_str_list(val)
            elif attr == "ingest_rig_tokens":
                val = _parse_rig_tokens(val)
            setattr(cfg, attr, val)

    return validate_config(cfg)
