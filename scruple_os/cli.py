"""Command-line interface for ScrupleOS."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import time
import tomllib
from pathlib import Path
from typing import Any

from . import __version__
from .collector import (
    append_jsonl,
    sync_push_net_headers,
    collect_once,
    detect_local_node_data_dir,
    push_record,
)
from .config import (
    ConfigError,
    collector_target_from_config,
    load_config,
    normalize_base_path,
)
from .crypto import (
    is_valid_scruple_address,
    npub_to_hex,
    schnorr_backend,
    validate_rig_id,
)
from .server import create_server


def _add_common_config_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", help="Path to TOML configuration file")
    p.add_argument("--log-dir", help="Directory containing JSONL telemetry logs")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scruple-os",
        description="ScrupleOS — watch-only Scruple (XSL) mining dashboard",
    )
    parser.add_argument("--version", action="version", version=f"scruple-os {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("serve", "check-config"):
        p = sub.add_parser(
            name,
            help="Start the dashboard HTTP server"
            if name == "serve"
            else "Validate configuration and print sanitized summary",
        )
        _add_common_config_flags(p)
        p.add_argument("--mode", choices=["local", "server"], help="Deployment mode")
        p.add_argument(
            "--deploy-target",
            choices=["local", "umbrel", "start9", "vps"],
            help="Deployment target profile",
        )
        p.add_argument("--bind", help="Bind IP/host (default 127.0.0.1)")
        p.add_argument("--port", type=int, help="Listen port (default 8787)")
        p.add_argument("--base-path", help="Reverse-proxy base path (default /)")
        p.add_argument(
            "--behind-tls",
            action="store_true",
            default=None,
            help="Set Secure cookie flag (when behind HTTPS proxy)",
        )
        p.add_argument(
            "--unsafe-lan-no-auth",
            action="store_true",
            default=None,
            help="Allow non-loopback bind without Nostr authentication",
        )
        p.add_argument(
            "--auth-mode",
            choices=["none", "nostr"],
            help="Authentication mode (none or nostr)",
        )
        p.add_argument(
            "--allowed-npubs",
            help="Comma-separated allowed npub1.../hex pubkeys for Nostr auth",
        )
        p.add_argument(
            "--expected-url",
            help="Exact canonical login URL signed in NIP-98 u tag",
        )
        p.add_argument(
            "--nip46-enabled",
            action="store_true",
            default=None,
            help="Enable opt-in NIP-46 remote signer login (QR / bunker://)",
        )
        p.add_argument(
            "--nip46-relays",
            help="Comma-separated wss:// relay URLs for NIP-46 handshake",
        )

    cp = sub.add_parser("collect", help="Collect rig, node RPC, and watch-only telemetry")
    _add_common_config_flags(cp)
    mode_grp = cp.add_mutually_exclusive_group()
    mode_grp.add_argument("--once", action="store_true", help="Collect once and exit (default)")
    mode_grp.add_argument(
        "--watch",
        type=int,
        nargs="?",
        const=60,
        metavar="SECS",
        help="Collect continuously every SECS seconds (default 60)",
    )
    cp.add_argument("--dry-run", action="store_true", help="Do not write JSONL files")
    cp.add_argument("--json", action="store_true", help="Print JSON record to stdout")
    cp.add_argument("--rig-id", help="Rig identifier (used in JSONL filename)")
    cp.add_argument("--transport", choices=["local", "ssh", "pool-only"], help="Collection transport")
    cp.add_argument("--ssh-host", help="SSH host alias/IP when transport=ssh")
    cp.add_argument("--rpc-url", help="Scruple node JSON-RPC URL")
    cp.add_argument("--node-data-dir", help="Scruple node data directory containing .cookie")
    cp.add_argument("--cookie-file", help="Explicit .cookie path for Scruple node RPC")
    cp.add_argument(
        "--external-apis",
        action="store_true",
        default=None,
        help="Enable opt-in external pool/rate API queries",
    )
    cp.add_argument("--push-url", help="Remote ScrupleOS ingest HTTPS URL")
    cp.add_argument("--push-token-file", help="Path to per-rig ingest secret token file")
    cp.add_argument(
        "--allow-insecure-http-push",
        action="store_true",
        default=None,
        help="Allow plaintext HTTP push to non-loopback hosts (not recommended)",
    )
    cp.add_argument("--fixture-dir", help="Offline fixture directory for deterministic tests")

    ip = sub.add_parser("init", help="First-run setup wizard generating scruple-os.toml")
    ip.add_argument("--output", default="scruple-os.toml", help="Output TOML path")
    ip.add_argument("--non-interactive", action="store_true", help="Do not prompt on stdin")
    ip.add_argument("--target", choices=["local", "umbrel", "start9", "vps"], default="local")
    ip.add_argument("--bind", default="")
    ip.add_argument("--port", type=int, default=8787)
    ip.add_argument("--base-path", default="/")
    ip.add_argument("--behind-tls", action="store_true")
    ip.add_argument("--allowed-npub", default="")
    ip.add_argument("--expected-url", default="")
    ip.add_argument("--rig-id", default="local")
    ip.add_argument("--transport", choices=["local", "ssh", "pool-only"], default="local")
    ip.add_argument("--ssh-host", default="")
    ip.add_argument("--node-data-dir", default="")
    ip.add_argument("--watch-address", default="")
    ip.add_argument("--log-dir", default="./data/logs")
    ip.add_argument("--pool-miner-api", action="store_true")
    ip.add_argument("--nip46-enabled", action="store_true")
    ip.add_argument("--enable-ingest", action="store_true")
    ip.add_argument("--auth-mode", choices=["none", "nostr"], default="")
    ip.add_argument("--pool-api-url", default="")
    ip.add_argument("--extra-pool-url", default="")
    ip.add_argument("--push-url", default="")
    ip.add_argument("--push-token-file", default="")
    ip.add_argument("--push-token-stdin", action="store_true")

    ap_allow = sub.add_parser("allowlist", help="Manage Nostr allowlist in scruple-os.toml")
    al_sub = ap_allow.add_subparsers(dest="allowlist_cmd", required=True)
    al_list = al_sub.add_parser("list", help="List configured allowed_npubs")
    al_list.add_argument("--config", default="scruple-os.toml")
    al_add = al_sub.add_parser("add", help="Add an npub1... or hex pubkey to allowed_npubs")
    al_add.add_argument("pubkey", help="Nostr npub1... or 64-char hex pubkey (never nsec)")
    al_add.add_argument("--config", default="scruple-os.toml")

    sub.add_parser("gen-token", help="Generate a 64-char hex secret token for ingest/metrics")

    dp = sub.add_parser("demo", help="Run offline demo dashboard on loopback with synthetic data")
    dp.add_argument("--port", type=int, default=8790, help="Loopback port (default 8790)")
    dp.add_argument("--data-dir", default="", help="Optional data dir (default: temporary, removed on exit)")
    dp.add_argument("--days", type=int, default=7, help="Days of synthetic telemetry to generate (default 7)")

    tok = sub.add_parser("token", help="Manage ingest rig tokens file (add/list/remove)")
    tok_sub = tok.add_subparsers(dest="token_cmd", required=True)
    for tname, th in (("add", "Generate and store a new rig token"), ("remove", "Remove a rig token"), ("list", "List rig IDs (never token values)")):
        tp = tok_sub.add_parser(tname, help=th)
        if tname in ("add", "remove"):
            tp.add_argument("rig_id", help="Rig ID (lowercase letters/digits/-/_)")
        tp.add_argument("--file", default="", help="Tokens TOML path (default: SCRUPLE_OS_INGEST_TOKENS_FILE or ./ingest-tokens.toml)")
    return parser


def _toml_quote(s: str) -> str:
    escaped = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _prompt(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    ans = input(f"{label}{suffix}: ").strip()
    return ans or default


def _run_init(args: argparse.Namespace) -> int:
    target = args.target
    bind = args.bind
    port = args.port
    base_path = args.base_path
    behind_tls = args.behind_tls
    allowed_npub = args.allowed_npub
    expected_url = args.expected_url
    rig_id = args.rig_id
    transport = args.transport
    ssh_host = args.ssh_host
    node_data_dir = args.node_data_dir
    watch_addr = args.watch_address
    log_dir = args.log_dir
    pool_miner_api = bool(args.pool_miner_api)
    nip46_enabled = args.nip46_enabled
    enable_ingest = args.enable_ingest
    auth_mode_arg = (getattr(args, "auth_mode", "") or "").strip().lower()
    pool_api_url = (getattr(args, "pool_api_url", "") or "").strip()
    extra_pool_url = (getattr(args, "extra_pool_url", "") or "").strip()
    push_url = (getattr(args, "push_url", "") or "").strip()
    push_token_file = (getattr(args, "push_token_file", "") or "").strip()
    push_token_stdin = bool(getattr(args, "push_token_stdin", False))

    if not args.non_interactive:
        target = _prompt("Deployment target (local/umbrel/start9/vps)", target).lower()
        if target not in ("local", "umbrel", "start9", "vps"):
            sys.stderr.write(f"scruple-os init: invalid target {target!r}\n")
            return 2
        rig_id = _prompt("Primary rig ID", rig_id)
        log_dir = _prompt("Telemetry log directory", log_dir)
        transport = _prompt("Collector transport (local/ssh/pool-only)", transport).lower()
        if transport not in ("local", "ssh", "pool-only"):
            sys.stderr.write(f"scruple-os init: invalid transport {transport!r}\n")
            return 2
        if transport == "ssh":
            ssh_host = _prompt("SSH host alias/IP for mining rig", ssh_host)
        if transport in ("local", "ssh"):
            node_data_dir = _prompt("Scruple node data-dir (optional, for RPC)", node_data_dir)
        watch_addr = _prompt("Watch-only payout address (optional, xsl1...)", watch_addr)
        if target != "local":
            allowed_npub = _prompt("Allowed Nostr npub1... (required for server mode)", allowed_npub)
            base_path = _prompt("Reverse proxy base path", base_path)
            expected_url = _prompt("Canonical login URL (https://.../api/v1/auth/login)", expected_url)

    if transport == "local" and not node_data_dir.strip():
        detected = detect_local_node_data_dir()
        if detected is not None:
            node_data_dir = str(detected)

    if transport == "pool-only":
        pool_miner_api = True
    external_apis = pool_miner_api

    # Per-target defaults:
    #   local: loopback bind, no auth.
    #   umbrel/start9: container bind 0.0.0.0; Umbrel app_proxy model => mode local, auth none, unsafe_lan_no_auth=true.
    #   vps: loopback behind reverse proxy, Nostr auth required, behind_tls default true.
    if not bind:
        bind = "0.0.0.0" if target in ("umbrel", "start9") else "127.0.0.1"
    base_path = normalize_base_path(base_path)
    if target == "vps" and not behind_tls:
        behind_tls = True
    if target == "local":
        mode = "local"
        auth_mode = "none"
    else:
        auth_mode = auth_mode_arg or ("nostr" if target == "vps" else "none")
        mode = "local" if auth_mode == "none" else "server"
    unsafe_lan_no_auth = (target in ("umbrel", "start9") and auth_mode == "none") or (
        auth_mode == "none" and bind not in ("127.0.0.1", "::1", "localhost")
    )

    validated_pool_url = ""
    validated_extra_urls: list[str] = []
    try:
        from .config import validate_upstream_url

        rig_id = validate_rig_id(rig_id)
        allowed_list: list[str] = []
        if allowed_npub.strip():
            npub_to_hex(allowed_npub.strip())
            allowed_list.append(allowed_npub.strip())
        elif auth_mode == "nostr":
            raise ConfigError("server/umbrel/start9/vps with Nostr auth requires --allowed-npub")
        watch_list: list[str] = []
        if watch_addr.strip():
            if not is_valid_scruple_address(watch_addr.strip()):
                raise ConfigError(f"Invalid Scruple watch-only address: {watch_addr!r}")
            watch_list.append(watch_addr.strip())
        if pool_api_url:
            validated_pool_url = validate_upstream_url(pool_api_url, "pool_api_url")
        if extra_pool_url:
            validated_extra_urls = [
                validate_upstream_url(u, "extra_pool_url")
                for u in [x.strip() for x in extra_pool_url.split(",") if x.strip()]
            ]
    except (ValueError, ConfigError) as exc:
        sys.stderr.write(f"scruple-os init error: {exc}\n")
        return 2

    ingest_tok = secrets.token_hex(32) if enable_ingest else ""
    npubs_toml = "[" + ", ".join(_toml_quote(k) for k in allowed_list) + "]"
    watch_toml = "[" + ", ".join(_toml_quote(a) for a in watch_list) + "]"
    rig_tokens_line = (
        f"rig_tokens = {{ {rig_id} = {_toml_quote(ingest_tok)} }}"
        if enable_ingest
        else "# rig_tokens = {}"
    )
    push_token_path = ""
    if push_token_stdin:
        tok_in = sys.stdin.read().strip()
        if len(tok_in) < 32:
            sys.stderr.write("scruple-os init error: --push-token-stdin token must be >= 32 characters\n")
            return 2
        push_token_path = push_token_file or str(Path(args.output).with_suffix(".token"))
        tp = Path(push_token_path).expanduser()
        tp.parent.mkdir(parents=True, exist_ok=True)
        tmp = tp.with_name(tp.name + ".tmp")
        tmp.write_text(tok_in + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        with open(tmp, "rb") as fh:
            os.fsync(fh.fileno())
        os.replace(tmp, tp)
    elif push_token_file:
        push_token_path = push_token_file

    toml_text = (
        f"[server]\n"
        f"mode = {_toml_quote(mode)}\n"
        f"deploy_target = {_toml_quote(target)}\n"
        f"bind = {_toml_quote(bind)}\n"
        f"port = {int(port)}\n"
        f"base_path = {_toml_quote(base_path)}\n"
        f"behind_tls = {'true' if behind_tls else 'false'}\n"
        f"trust_proxy_headers = {'true' if target == 'vps' else 'false'}\n"
        f"unsafe_lan_no_auth = {'true' if unsafe_lan_no_auth else 'false'}\n\n"
        f"[storage]\n"
        f"log_dir = {_toml_quote(log_dir)}\n\n"
        f"[auth]\n"
        f"mode = {_toml_quote(auth_mode)}\n"
        f"allowed_npubs = {npubs_toml}\n"
        f"expected_url = {_toml_quote(expected_url)}\n"
        f"nip46_enabled = {'true' if nip46_enabled else 'false'}\n\n"
        f"[watch_only]\n"
        f"enabled = true\n"
        f"mask_addresses = {'true' if target == 'vps' else 'false'}\n"
        f"addresses = {watch_toml}\n\n"
        f"[ingest]\n"
        f"enabled = {'true' if enable_ingest else 'false'}\n"
        f"{rig_tokens_line}\n\n"
        f"[collector]\n"
        f"rig_id = {_toml_quote(rig_id)}\n"
        f"transport = {_toml_quote(transport)}\n"
        + (f"ssh_host = {_toml_quote(ssh_host)}\n" if ssh_host.strip() else "")
        + f"node_data_dir = {_toml_quote(node_data_dir)}\n"
        f"external_apis = {'true' if external_apis else 'false'}\n"
        f"pool_miner_api_enabled = {'true' if pool_miner_api else 'false'}\n"
        + (f"pool_api_url = {_toml_quote(validated_pool_url)}\n" if validated_pool_url else "")
        + (f"extra_pool_urls = [{', '.join(_toml_quote(u) for u in validated_extra_urls)}]\n" if validated_extra_urls else "")
        + (f"push_url = {_toml_quote(push_url)}\n" if push_url else "")
        + (f"push_token_file = {_toml_quote(push_token_path)}\n" if push_token_path else "")
    )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(toml_text, encoding="utf-8")
    os.chmod(out_path, 0o600)

    # Validate generated config immediately
    try:
        load_config(config_path=out_path, env={})
    except ConfigError as exc:
        sys.stderr.write(f"scruple-os init validation error: {exc}\n")
        return 2

    print(f"Wrote validated config to {out_path} (mode 0600).")
    if enable_ingest:
        print(f"Generated ingest token for {rig_id} inside {out_path} (keep secret).")
    print(f"Run: python3 -m scruple_os serve --config {out_path}")
    return 0


def _write_tokens_file(path: Path, body: str) -> None:
    """Atomically write a tokens TOML file with mode 0600 (temp + fsync + os.replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(body, encoding="utf-8")
    os.chmod(tmp, 0o600)
    with open(tmp, "rb") as fh:
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _run_token(args: argparse.Namespace) -> int:
    """Manage the ingest rig tokens file (atomic chmod 600 writes, never prints existing tokens)."""
    path_str = (getattr(args, "file", "") or "").strip() or os.environ.get("SCRUPLE_OS_INGEST_TOKENS_FILE", "").strip() or "ingest-tokens.toml"
    path = Path(path_str).expanduser()
    from .config import load_ingest_tokens_file, validate_ingest_tokens

    raw: dict[str, str] = {}
    if path.exists():
        try:
            raw = load_ingest_tokens_file(path)
        except ConfigError as exc:
            sys.stderr.write(f"scruple-os token: {exc}\n")
            return 2
    tokens = validate_ingest_tokens(raw) if raw else {}

    cmd = args.token_cmd
    if cmd == "list":
        print(json.dumps({"file": str(path), "tokens": [{"rig_id": k, "token_length": len(v)} for k, v in sorted(tokens.items())]}, indent=2))
        return 0

    rid = args.rig_id
    try:
        rid = validate_rig_id(rid)
    except ValueError as exc:
        sys.stderr.write(f"scruple-os token: {exc}\n")
        return 2

    if cmd == "add":
        tok = secrets.token_hex(32)
        tokens[rid] = tok
        body = "[rig_tokens]\n" + "".join(f"{_toml_quote(k)} = {_toml_quote(v)}\n" for k, v in sorted(tokens.items()))
        try:
            _write_tokens_file(path, body)
        except OSError as exc:
            sys.stderr.write(f"scruple-os token: cannot write {path}: {exc}\n")
            return 2
        print(f"Added token for {rid} to {path} (mode 0600).")
        print(f"Token (shown once): {tok}")
        return 0

    if cmd == "remove":
        if rid not in tokens:
            sys.stderr.write(f"scruple-os token: rig {rid!r} not found in {path}\n")
            return 2
        del tokens[rid]
        body = "[rig_tokens]\n" + "".join(f"{_toml_quote(k)} = {_toml_quote(v)}\n" for k, v in sorted(tokens.items()))
        try:
            _write_tokens_file(path, body)
        except OSError as exc:
            sys.stderr.write(f"scruple-os token: cannot write {path}: {exc}\n")
            return 2
        print(f"Removed token for {rid} from {path}.")
        return 0

    sys.stderr.write("scruple-os token: unknown subcommand\n")
    return 2


def _run_allowlist(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config)
    if not cfg_path.exists():
        sys.stderr.write(f"scruple-os allowlist: config not found: {cfg_path}\n")
        return 2
    raw = cfg_path.read_text(encoding="utf-8")
    try:
        data = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        sys.stderr.write(f"scruple-os allowlist: invalid TOML: {exc}\n")
        return 2

    existing = list((data.get("auth") or {}).get("allowed_npubs") or [])
    if args.allowlist_cmd == "list":
        print(json.dumps({"allowed_npubs": existing}, indent=2))
        return 0

    cand = args.pubkey.strip()
    try:
        cand_hex = npub_to_hex(cand)
    except ValueError as exc:
        sys.stderr.write(f"scruple-os allowlist error: {exc}\n")
        return 2

    existing_hex = {npub_to_hex(k) for k in existing}
    if cand_hex not in existing_hex:
        existing.append(cand)
    replacement = "allowed_npubs = [" + ", ".join(_toml_quote(k) for k in existing) + "]"

    if re.search(r"(?m)^allowed_npubs\s*=.*$", raw):
        updated = re.sub(r"(?m)^allowed_npubs\s*=.*$", replacement, raw, count=1)
    elif "[auth]" in raw:
        updated = raw.replace("[auth]", f"[auth]\n{replacement}", 1)
    else:
        updated = raw.rstrip() + f"\n\n[auth]\n{replacement}\n"

    cfg_path.write_text(updated, encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    print(json.dumps({"ok": True, "allowed_npubs": existing}, indent=2))
    return 0


def _overrides_from_args(args: argparse.Namespace) -> dict[str, Any]:
    if args.command == "collect":
        return {
            "log_dir": args.log_dir,
            "collector_rig_id": args.rig_id,
            "collector_transport": args.transport,
            "collector_ssh_host": args.ssh_host,
            "collector_rpc_url": args.rpc_url,
            "collector_node_data_dir": args.node_data_dir,
            "collector_rpc_cookie_file": args.cookie_file,
            "collector_external_apis": args.external_apis,
            "collector_push_url": args.push_url,
            "collector_push_token_file": args.push_token_file,
            "collector_allow_insecure_http_push": args.allow_insecure_http_push,
        }
    return {
        "mode": args.mode,
        "deploy_target": args.deploy_target,
        "bind": args.bind,
        "port": args.port,
        "base_path": args.base_path,
        "behind_tls": args.behind_tls,
        "unsafe_lan_no_auth": args.unsafe_lan_no_auth,
        "log_dir": args.log_dir,
        "auth_mode": args.auth_mode,
        "allowed_npubs": args.allowed_npubs,
        "expected_url": args.expected_url,
        "nip46_enabled": args.nip46_enabled,
        "nip46_relays": args.nip46_relays,
    }


def _run_collect(args: argparse.Namespace, cfg: Any) -> int:
    target = collector_target_from_config(cfg)
    fixture_dir = Path(args.fixture_dir) if args.fixture_dir else None
    first_pass = True

    while True:
        if not first_pass and args.watch is not None and args.config:
            try:
                cfg = load_config(
                    config_path=args.config,
                    overrides=_overrides_from_args(args),
                )
                target = collector_target_from_config(cfg)
            except ConfigError as exc:
                sys.stderr.write(f"scruple-os collect config reload error: {exc}\n")
        first_pass = False
        try:
            rec = collect_once(target, fixture_dir=fixture_dir)
            if not args.dry_run:
                append_jsonl(target.log_dir, rec)
                if cfg.collector_push_url:
                    push_log_key = None
                    lkf = getattr(cfg, "collector_push_logkey_file", None)
                    if lkf is not None:
                        try:
                            push_log_key = lkf.read_text(encoding="utf-8").strip() or None
                        except OSError:
                            push_log_key = None
                    push_record(
                        rec,
                        push_url=cfg.collector_push_url,
                        rig_id=target.rig_id,
                        token=cfg.collector_push_token,
                        allow_insecure_http=cfg.collector_allow_insecure_http_push,
                        log_key=push_log_key,
                    )
                    try:
                        sync_push_net_headers(target, cfg)
                    except Exception as exc:
                        sys.stderr.write(f"scruple-os net-headers sync note: {str(exc)[:120]}\n")
                try:
                    from .private_index import build_and_push_private_snapshot
                    build_and_push_private_snapshot(target, cfg)
                except Exception as priv_exc:
                    sys.stderr.write(f"scruple-os private wallets note: {str(priv_exc)[:120]}\n")
        except Exception as exc:
            sys.stderr.write(f"scruple-os collect error: {exc}\n")
            if args.watch is None:
                return 2
            time.sleep(max(5, args.watch))
            continue

        if args.json:
            print(json.dumps(rec, indent=2))
        else:
            d = rec["derived"]
            hh = rec["host_health"]
            hr = f"{d['total_hashrate_hps']:.1f} H/s" if d["total_hashrate_hps"] is not None else "UNAVAIL"
            print(
                f"[{rec['collected_at']}] rig={rec['rig_id']} mode={rec['miners']['mode']} "
                f"hr={hr} temp={hh.get('temp_c')}C node_h={(rec.get('node') or {}).get('height')}"
            )

        if args.watch is None:
            return 0
        time.sleep(max(5, args.watch))


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "gen-token":
        print(secrets.token_hex(32))
        return 0
    if args.command == "init":
        return _run_init(args)
    if args.command == "allowlist":
        return _run_allowlist(args)
    if args.command == "token":
        return _run_token(args)
    if args.command == "demo":
        from .demo import run_demo
        return run_demo(port=args.port, data_dir=(args.data_dir or None), days=args.days)

    # cwd scruple-os.toml fallback when --config omitted (serve/collect/check-config)
    cfg_path = args.config
    if not cfg_path and Path("scruple-os.toml").is_file():
        cfg_path = "scruple-os.toml"

    try:
        cfg = load_config(
            config_path=cfg_path,
            overrides=_overrides_from_args(args),
        )
    except ConfigError as exc:
        sys.stderr.write(f"scruple-os: config error: {exc}\n")
        return 2

    if args.command == "collect":
        return _run_collect(args, cfg)

    if args.command == "check-config":
        summary = {
            "ok": True,
            "version": __version__,
            "mode": cfg.mode,
            "deploy_target": cfg.deploy_target,
            "bind": cfg.bind,
            "port": cfg.port,
            "base_path": cfg.base_path,
            "behind_tls": cfg.behind_tls,
            "auth_mode": cfg.auth_mode,
            "allowed_pubkeys_count": len(cfg.allowed_pubkeys_hex),
            "log_dir": str(cfg.log_dir),
            "watch_only_enabled": cfg.watch_only_enabled,
            "watch_only_mask_addresses": cfg.watch_only_mask_addresses,
            "ingest_enabled": cfg.ingest_enabled,
            "ingest_rigs_count": len(cfg.ingest_rig_tokens),
            "metrics_enabled": cfg.metrics_enabled,
            "metrics_scrape_token_configured": bool(cfg.metrics_scrape_token),
            "nip46_enabled": cfg.nip46_enabled,
            "collector_rig_id": cfg.collector_rig_id,
            "collector_transport": cfg.collector_transport,
            "schnorr_backend": schnorr_backend(),
        }
        print(json.dumps(summary, indent=2))
        return 0

    if not cfg.is_loopback and cfg.auth_mode == "none" and cfg.unsafe_lan_no_auth:
        sys.stderr.write(
            "WARNING: --unsafe-lan-no-auth active on non-loopback bind; "
            "anyone on the network can view mining telemetry.\n"
        )

    cfg_path: Path | None = None
    if getattr(args, "config", None):
        cfg_path = Path(args.config).expanduser()
    elif Path("scruple-os.toml").exists():
        cfg_path = Path("scruple-os.toml")

    srv = create_server(cfg, config_path=cfg_path)
    actual_port = srv.server_address[1]
    sys.stderr.write(
        f"scruple-os {__version__}: http://{cfg.bind}:{actual_port}{cfg.base_path} "
        f"mode={cfg.mode} target={cfg.deploy_target} auth={cfg.auth_mode} "
        f"schnorr={schnorr_backend()}\n"
    )
    sys.stderr.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
