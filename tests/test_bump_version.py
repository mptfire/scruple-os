"""Tests for scripts/bump-version.py using an isolated fixture copy."""

from __future__ import annotations

import importlib.util
import re
import shutil
from pathlib import Path


def _load_bump_module():
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("bump_version", root / "scripts" / "bump-version.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


CARRIERS = [
    "pyproject.toml",
    "scruple_os/__init__.py",
    "scruple_os/static/index.html",
    "deploy/umbrel/umbrel-app.yml",
    "deploy/umbrel/docker-compose.portainer-dind.yml",
    "deploy/umbrel/docker-compose.yml",
    "deploy/umbrel/README.md",
    "docker-compose.yml",
    ".env.example",
    "deploy/vps/docker-compose.yml",
    "deploy/vps/.env.example",
    "deploy/vps/README.md",
    "README.md",
    "CHANGELOG.md",
]


def _make_fixture(tmp_path: Path) -> Path:
    root = Path(__file__).resolve().parents[1]
    for rel in CARRIERS:
        src = root / rel
        if not src.is_file():
            continue
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    # normalize to a known baseline so assertions don't depend on live repo version
    for rel, pat, rep in [
        ("pyproject.toml", r'^version = "[^"]+"', 'version = "1.0.0"'),
        ("scruple_os/__init__.py", r'^__version__ = "[^"]+"', '__version__ = "1.0.0"'),
        ("deploy/umbrel/umbrel-app.yml", r'^version: "[^"]+"', 'version: "1.0.0"'),
    ]:
        p = tmp_path / rel
        if p.is_file():
            p.write_text(re.sub(pat, rep, p.read_text(), flags=re.M))
    for rel in CARRIERS:
        p = tmp_path / rel
        if p.is_file() and rel not in ("pyproject.toml", "scruple_os/__init__.py", "deploy/umbrel/umbrel-app.yml"):
            p.write_text(re.sub(r"(scruple-os:)([0-9][0-9A-Za-z._-]*)", r"\g<1>1.0.0", p.read_text()))
    return tmp_path


def test_bump_version_updates_all_carriers_and_is_idempotent(tmp_path: Path) -> None:
    mod = _load_bump_module()
    root = _make_fixture(tmp_path)

    changed = mod.bump("1.0.1", root)
    assert "pyproject.toml" in changed
    assert 'version = "1.0.1"' in (root / "pyproject.toml").read_text()
    assert '__version__ = "1.0.1"' in (root / "scruple_os/__init__.py").read_text()
    assert "?v=1.0.1" in (root / "scruple_os/static/index.html").read_text()
    assert 'version: "1.0.1"' in (root / "deploy/umbrel/umbrel-app.yml").read_text()
    for rel in [
        "deploy/umbrel/docker-compose.portainer-dind.yml",
        "deploy/umbrel/docker-compose.yml",
        "docker-compose.yml",
        "deploy/vps/docker-compose.yml",
        ".env.example",
        "deploy/vps/.env.example",
        "README.md",
        "deploy/vps/README.md",
        "deploy/umbrel/README.md",
    ]:
        p = root / rel
        if p.is_file():
            txt = p.read_text()
            if re.search(r"scruple-os:\d", txt):
                assert "scruple-os:1.0.1" in txt, rel
                assert "scruple-os:1.0.0" not in txt, f"stale image tag in {rel}"
    # CHANGELOG got a new section
    assert "## 1.0.1" in (root / "CHANGELOG.md").read_text()

    # idempotent second run
    changed2 = mod.bump("1.0.1", root)
    assert isinstance(changed2, list)
    assert 'version = "1.0.1"' in (root / "pyproject.toml").read_text()


def test_bump_version_rejects_invalid_semver(tmp_path: Path) -> None:
    mod = _load_bump_module()
    root = _make_fixture(tmp_path)
    try:
        mod.bump("not-a-version", root)
    except SystemExit as exc:
        assert "invalid semver" in str(exc)
    else:
        raise AssertionError("invalid semver accepted")
