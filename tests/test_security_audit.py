"""Security & privacy audit remediation tests (Host rebinding, CSRF, no-store CSS, SSH argv, RO config)."""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from scruple_os.collector import _run_ssh_stdin
from scruple_os.config import ConfigError, load_config
from scruple_os.server import create_server


def _http_req(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def test_loopback_host_rebinding_same_origin_and_brand_css_no_store(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    cfg = load_config(env={}, overrides={"log_dir": log_dir, "port": 0})
    srv = create_server(cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"

        # 1. Valid loopback Hosts succeed and brand.css serves Cache-Control: no-store
        for good_host in (f"127.0.0.1:{port}", f"localhost:{port}"):
            st, hdrs, _ = _http_req(f"{base}/static/brand.css", headers={"Host": good_host})
            assert st == 200
            assert hdrs.get("cache-control") == "no-store"

        # Cache-busted CSS link in index HTML resolves with 200 and no-store
        import re as _re
        st_idx, _, idx_raw = _http_req(f"{base}/")
        assert st_idx == 200
        m_css = _re.search(rb'href="(static/brand\.css\?v=[0-9a-f]{10})"', idx_raw)
        assert m_css is not None
        st_vcss, hdrs_vcss, body_vcss = _http_req(f"{base}/{m_css.group(1).decode('ascii')}")
        assert st_vcss == 200
        assert hdrs_vcss.get("cache-control") == "no-store"
        assert b"#cfgModal" in body_vcss

        # 2. DNS-rebinding Host header rejected with 403
        st, _, _ = _http_req(f"{base}/api/v1/fleet", headers={"Host": f"evil.example:{port}"})
        assert st == 403
        st, _, _ = _http_req(f"{base}/api/v1/refresh", method="POST", headers={"Host": f"evil.example:{port}"}, body=b"")
        assert st == 403

        # 3. Cross-origin Sec-Fetch-Site or mismatched Origin rejected on POST /settings and /refresh
        for ep, body, ctype in (
            ("/api/v1/settings", b"{}", "application/json"),
            ("/api/v1/refresh", b"", "text/plain"),
        ):
            st, _, _ = _http_req(
                f"{base}{ep}",
                method="POST",
                headers={"Sec-Fetch-Site": "cross-site", "Content-Type": ctype},
                body=body,
            )
            assert st == 403
            st, _, _ = _http_req(
                f"{base}{ep}",
                method="POST",
                headers={"Origin": "https://evil.example", "Content-Type": ctype},
                body=body,
            )
            assert st == 403

        # 4. Same-origin Origin header allowed on POST /settings
        st, _, raw = _http_req(
            f"{base}/api/v1/settings",
            method="POST",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
            },
            body=json.dumps({"window_start_hour": 0, "window_end_hour": 24}).encode("utf-8"),
        )
        assert st == 200
        assert json.loads(raw)["ok"] is True
    finally:
        srv.shutdown()
        srv.server_close()


def test_ssh_host_rejects_option_injection_and_uses_double_dash(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="ssh_host"):
        load_config(
            env={},
            overrides={
                "log_dir": tmp_path,
                "collector_transport": "ssh",
                "collector_ssh_host": "-oProxyCommand=id",
            },
        )
    with pytest.raises(ValueError, match="Invalid ssh_host"):
        _run_ssh_stdin("-oProxyCommand=id", "echo hi", ["bash", "-s"], 5)

    captured: list[list[str]] = []

    def _fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        captured.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    with mock.patch("scruple_os.collector.subprocess.run", side_effect=_fake_run):
        res = _run_ssh_stdin("rig01.lan", "echo hi", ["bash", "-s"], 5)
    assert res == "ok"
    assert len(captured) == 1
    cmd = captured[0]
    idx = cmd.index("--")
    assert cmd[idx + 1] == "rig01.lan"


def test_read_only_config_file_disables_settings_write(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("chmod read-only test requires non-root uid")

    ro_dir = tmp_path / "ro"
    ro_dir.mkdir()
    toml_path = ro_dir / "scruple-os.toml"
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    toml_path.write_text(f'[storage]\nlog_dir = "{log_dir}"\n', encoding="utf-8")

    cfg = load_config(config_path=toml_path, env={}, overrides={"port": 0})
    os.chmod(toml_path, 0o400)
    os.chmod(ro_dir, 0o500)

    srv = create_server(cfg, config_path=toml_path)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        st, _, cfg_raw = _http_req(f"{base}/api/v1/config")
        assert st == 200
        assert json.loads(cfg_raw)["settings_writable"] is False

        st, _, err_raw = _http_req(
            f"{base}/api/v1/settings",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"window_start_hour": 0}).encode("utf-8"),
        )
        assert st == 403
        assert json.loads(err_raw)["ok"] is False
    finally:
        os.chmod(ro_dir, 0o700)
        os.chmod(toml_path, 0o600)
        srv.shutdown()
        srv.server_close()


def test_toml_literal_control_char_escaping_and_finite_float() -> None:
    import math
    import tomllib
    from scruple_os.config import _toml_literal

    raw_val = 'line1\\nline2\\r\\t\\"q\\"'
    raw = f'v = {_toml_literal(raw_val)}\n'
    # Test actual control chars too
    val = 'line1\nline2\r\t"q"\\'
    parsed = tomllib.loads(f"v = {_toml_literal(val)}\n")
    assert parsed["v"] == val
    with pytest.raises(ValueError, match="finite"):
        _toml_literal(math.nan)
    with pytest.raises(ValueError, match="finite"):
        _toml_literal(math.inf)


def test_http_redirects_blocked_and_rpc_response_bounded(tmp_path: Path) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from scruple_os.collector import push_record
    from scruple_os.rpc import MAX_RPC_RESPONSE_BYTES, RpcError, ScrupleRpcClient

    class _TrapHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/elsewhere")
                self.end_headers()
                return
            if self.path == "/huge":
                payload = b'{"ok":true,"result":"' + (b"x" * (MAX_RPC_RESPONSE_BYTES + 32)) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                self.wfile.flush()
                # let bounded client finish reading MAX+1 and close before server closes socket
                time.sleep(0.15)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TrapHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        with pytest.raises(RpcError, match="HTTP 302"):
            ScrupleRpcClient(f"http://127.0.0.1:{port}/redirect").call("info")
        with pytest.raises(RpcError, match="maximum size"):
            ScrupleRpcClient(f"http://127.0.0.1:{port}/huge").call("info")
        with pytest.raises(RuntimeError, match="HTTP 302"):
            push_record(
                {"collected_at": "2026-12-14T15:00:00Z"},
                f"http://127.0.0.1:{port}/redirect",
                "rig-1",
                "t" * 32,
            )
    finally:
        srv.shutdown()
        srv.server_close()


def test_logout_same_origin_and_base_path_boundary(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    cfg = load_config(env={}, overrides={"log_dir": log_dir, "port": 0, "base_path": "/scruple"})
    srv = create_server(cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        st, _, _ = _http_req(
            f"{base}/scruple/api/v1/auth/logout",
            method="POST",
            headers={"Sec-Fetch-Site": "cross-site"},
            body=b"",
        )
        assert st == 403
        st_evil, _, _ = _http_req(f"{base}/scruple-evil/api/v1/auth/status")
        assert st_evil == 404
        st_ok, _, _ = _http_req(f"{base}/scruple/api/v1/auth/status")
        assert st_ok == 200
    finally:
        srv.shutdown()
        srv.server_close()
