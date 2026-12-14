"""Tests for read-only Scruple JSON-RPC client, PoW math, and watch-only snapshots."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from scruple_os.rpc import (
    RpcError,
    RpcSecurityError,
    ScrupleRpcClient,
    bits_to_difficulty_hashes,
    epoch_info,
    fetch_node_snapshot,
    fetch_watch_only_snapshot,
)

PAYOUT_ADDR = "xsl1:" + ("ab" * 32)


class _MockRpcServer(ThreadingHTTPServer):
    def __init__(self, cookie_path: Path, current_cookie: list[str]) -> None:
        self.cookie_path = cookie_path
        self.current_cookie = current_cookie
        self.calls: list[str] = []
        super().__init__(("127.0.0.1", 0), _MockRpcHandler)


class _MockRpcHandler(BaseHTTPRequestHandler):
    server: _MockRpcServer

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        expected = base64.b64encode(f":{self.server.current_cookie[0]}".encode()).decode()
        if self.headers.get("Authorization") != f"Basic {expected}":
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"ok":false,"error":"unauthorized"}')
            return

        length = int(self.headers.get("Content-Length") or 0)
        req = json.loads(self.rfile.read(length).decode("utf-8"))
        method = req["method"]
        self.server.calls.append(method)

        if method == "info":
            res = {
                "height": 2942,
                "header_height": 2942,
                "tip_hash": "aa" * 32,
                "genesis_hash": "bb" * 32,
                "mempool_len": 1,
                "mempool_bytes": 338,
                "utxo_count": 500,
                "pruned_below_height": 942,
                "next_target_bits": "0x1d01529d",
                "peers": ["1.2.3.4:18333"],
                "connected_peers": 8,
                "ban_count": 0,
                "network": "mainnet",
                "coinbase_maturity": 24,
                "block_reward": 100_000_000,
                "txindex": False,
                "clock_skew_warnings": 0,
                "dsproof_count": 0,
            }
        elif method == "mempool":
            res = {"count": 1, "bytes": 338, "txs": []}
        elif method == "get_headers":
            res = {
                "tip_height": 2942,
                "headers": [
                    {"height": 2940, "timestamp": 1797260000},
                    {"height": 2941, "timestamp": 1797260300},
                    {"height": 2942, "timestamp": 1797260600},
                ],
            }
        elif method == "utxos":
            res = [
                {
                    "outpoint": {"height": 2900, "tx_index": 0, "out_index": 0},
                    "utxo": {
                        "txid": [0] * 32,
                        "output": {"addr_version": 1, "addr_hash": [0] * 32, "amount": 100_000_000},
                        "is_coinbase": True,
                    },
                    "mature": True,
                },
                {
                    "outpoint": {"height": 2935, "tx_index": 0, "out_index": 0},
                    "utxo": {
                        "txid": [1] * 32,
                        "output": {"addr_version": 1, "addr_hash": [0] * 32, "amount": 100_000_000},
                        "is_coinbase": True,
                    },
                    "mature": False,
                },
            ]
        elif method == "address_history":
            res = [
                {
                    "txid": "ab" * 32,
                    "direction": "received",
                    "amount": 100_000_000,
                    "fee": 0,
                    "block_height": 2935,
                    "timestamp": 1797259000,
                    "confirmations": 8,
                    "coinbase": True,
                    "wallet_outputs": [{"out_index": 0, "addr_hash": "ff" * 32, "amount": 100_000_000}],
                    "wallet_inputs": [],
                    "external_outputs": [],
                    "raw_hex": "deadbeef" * 20,
                }
            ]
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":false,"error":"unknown"}')
            return

        payload = json.dumps({"ok": True, "result": res}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def test_read_only_allowlist_blocks_mutating_methods(tmp_path: Path) -> None:
    client = ScrupleRpcClient("http://127.0.0.1:18332", data_dir=tmp_path)
    for forbidden in ("mine", "get_block_template", "submit_block", "submit_tx", "bump_tx", "add_peer"):
        with pytest.raises(RpcSecurityError, match="blocked by read-only allowlist"):
            client.call(forbidden, {})


def test_difficulty_and_epoch_math() -> None:
    diff = bits_to_difficulty_hashes("0x1d01529d")
    assert diff is not None
    assert abs(diff - 3_247_101_306.0) / 3_247_101_306.0 < 0.001

    ep = epoch_info(2942)
    assert ep["randomx_epoch"] == 1
    assert ep["randomx_blocks_until_rotation"] == 1154
    assert ep["randomx_epoch_progress_pct"] == pytest.approx(43.65, abs=0.01)


def test_rpc_cookie_rotation_node_and_watch_only(tmp_path: Path) -> None:
    cookie_file = tmp_path / ".cookie"
    cookie_file.write_text("old_cookie_token", encoding="utf-8")
    current_cookie = ["old_cookie_token"]
    srv = _MockRpcServer(cookie_file, current_cookie)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        client = ScrupleRpcClient(
            f"http://127.0.0.1:{srv.server_address[1]}", data_dir=tmp_path
        )
        # First call caches old cookie
        node = fetch_node_snapshot(client)
        assert node["ok"] is True
        assert node["height"] == 2942
        assert node["avg_block_time_secs"] == 300.0
        assert node["randomx_epoch"] == 1

        # Simulate node restart rotating .cookie on disk
        current_cookie[0] = "rotated_cookie_token"
        cookie_file.write_text("rotated_cookie_token", encoding="utf-8")

        wo = fetch_watch_only_snapshot(
            client,
            addresses=[PAYOUT_ADDR],
            chain_height=node["height"],
            coinbase_maturity=node["coinbase_maturity"],
            mask=True,
        )
        assert wo["ok"] is True
        assert wo["mature_xsl"] == 1.0
        assert wo["immature_xsl"] == 1.0
        assert wo["total_xsl"] == 2.0
        assert wo["masked_address"] == "xsl1:abab...abab"
        assert len(wo["immature_blocks"]) == 1
        # Height 2935 + 24 maturity = 2959; chain_height=2942 (next_h=2943) -> 16 blocks remaining
        assert wo["immature_blocks"][0]["blocks_remaining"] == 16
        assert wo["immature_blocks"][0]["maturity_target"] == 2959

        # Ensure raw_hex and full wallet addresses are stripped from recent_events
        ev = wo["recent_events"][0]
        assert "raw_hex" not in ev
        assert "wallet_outputs" not in ev
        assert ev["txid_short"] == "abababab...ababab"

        # If disk cookie doesn't fix 401, RpcError is raised without leaking secret
        current_cookie[0] = "mismatch_secret_value"
        with pytest.raises(RpcError) as exc_info:
            client.call("info")
        assert "mismatch_secret_value" not in str(exc_info.value)
    finally:
        srv.shutdown()
        srv.server_close()
