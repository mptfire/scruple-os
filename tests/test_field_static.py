from __future__ import annotations

import threading
import urllib.request
from pathlib import Path

from scruple_os.config import load_config
from scruple_os.server import create_server


def test_field_static_route_and_csp(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    cfg = load_config(env={}, overrides={"port": 0, "log_dir": log_dir, "mode": "local", "auth_mode": "none", "deploy_target": "local"})
    srv = create_server(cfg)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/static/field.js", timeout=5) as r:
            assert r.status == 200
            assert "javascript" in (r.headers.get("Content-Type") or "")
            body = r.read().decode("utf-8")
        assert ".innerHTML" not in body
        assert "http://" not in body and "https://" not in body
    finally:
        srv.shutdown()
        srv.server_close()
