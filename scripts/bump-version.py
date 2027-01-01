#!/usr/bin/env python3
"""Atomically bump the ScrupleOS version across every versioned carrier.

Usage: python3 scripts/bump-version.py <semver> [--root DIR]

Carriers:
  - pyproject.toml (version = "...")
  - scruple_os/__init__.py (__version__ = "...")
  - scruple_os/static/index.html (?v=...)
  - deploy/umbrel/umbrel-app.yml (version: "...")
  - deploy/umbrel/docker-compose.portainer-dind.yml (image tag + comments)
  - deploy/umbrel/docker-compose.yml (image tag / SCRUPLE_OS_IMAGE default)
  - deploy/umbrel/README.md (docker build/run examples)
  - docker-compose.yml (image tag if present)
  - deploy/vps/docker-compose.yml (image tag / SCRUPLE_OS_IMAGE default)
  - README.md + deploy/vps/README.md (docker run/pull/compose image references)
  - CHANGELOG.md (ensure a section heading exists for the new version)
  - deploy/start9/manifest.yaml only if present and requested via --include-start9
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
_STAGED: list[tuple[Path, str]] = []


def _stage(path: Path, content: str) -> None:
    _STAGED.append((path, content))


def _sub_exact(path: Path, pattern: str, repl: str, *, required: bool) -> None:
    if not path.is_file():
        if required:
            raise SystemExit(f"missing required carrier: {path}")
        return
    text = path.read_text(encoding="utf-8")
    new, n = re.subn(pattern, repl, text, flags=re.M)
    if required and n == 0:
        raise SystemExit(f"expected pattern not found in {path}: {pattern}")
    if n:
        _stage(path, new)


def _write(staged: list[tuple[Path, str]]) -> None:
    for path, content in staged:
        tmp = path.with_name(path.name + ".bump.tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(path)


def bump(version: str, root: Path, *, include_start9: bool = False) -> list[str]:
    if not SEMVER_RE.match(version):
        raise SystemExit(f"invalid semver: {version!r}")
    _STAGED.clear()
    changed: list[str] = []

    # 1. pyproject.toml
    _sub_exact(root / "pyproject.toml", r'^version = "[^"]+"', f'version = "{version}"', required=True)
    # 2. package __init__
    _sub_exact(root / "scruple_os/__init__.py", r'^__version__ = "[^"]+"', f'__version__ = "{version}"', required=True)
    # 3. index.html cache-bust query strings
    _sub_exact(root / "scruple_os/static/index.html", r"\?v=[0-9A-Za-z._-]+", f"?v={version}", required=True)
    # 4. umbrel-app.yml
    _sub_exact(root / "deploy/umbrel/umbrel-app.yml", r'^version: "[^"]+"', f'version: "{version}"', required=False)

    # 5-9. image tag carriers (scruple-os:<tag> and SCRUPLE_OS_IMAGE:-...:<tag>)
    image_files = [
        "deploy/umbrel/docker-compose.portainer-dind.yml",
        "deploy/umbrel/docker-compose.yml",
        "deploy/umbrel/README.md",
        "docker-compose.yml",
        ".env.example",
        "deploy/vps/docker-compose.yml",
        "deploy/vps/.env.example",
        "deploy/vps/README.md",
        "README.md",
    ]
    for rel in image_files:
        p = root / rel
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8")
        new = re.sub(r"(scruple-os:)([0-9][0-9A-Za-z._-]*)", rf"\g<1>{version}", text)
        # ${SCRUPLE_OS_IMAGE:-ghcr.io/owner/scruple-os:1.0.0} double bump guard is fine (same group)
        new = re.sub(r"(:-)([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)\}", rf"\g<1>{version}}}", new)
        if new != text:
            _stage(p, new)

    # 10. start9 (optional)
    if include_start9:
        _sub_exact(root / "deploy/start9/manifest.yaml", r"^version: .+$", f"version: {version}", required=True)

    # 11. CHANGELOG stub (only if file exists and lacks the section)
    cl = root / "CHANGELOG.md"
    if cl.is_file():
        text = cl.read_text(encoding="utf-8")
        if f"## {version}" not in text and f"## [{version}]" not in text:
            lines = text.splitlines(keepends=True)
            out = []
            inserted = False
            for line in lines:
                out.append(line)
                if not inserted and line.startswith("## "):
                    continue
                if not inserted and line.startswith("# "):
                    out.append("\n")
                    out.append(f"## {version}\n\n- TBD\n\n")
                    inserted = True
            if not inserted:
                out = [f"# Changelog\n\n## {version}\n\n- TBD\n\n"] + lines
            _stage(cl, "".join(out))

    # validate TOML parse of pyproject from staged content
    for path, content in _STAGED:
        changed.append(str(path.relative_to(root)))
        if path.name == "pyproject.toml":
            parsed = tomllib.loads(content)
            if parsed["project"]["version"] != version:
                raise SystemExit("pyproject.toml version validation failed")

    if "pyproject.toml" not in changed:
        raise SystemExit("no carriers updated (pyproject.toml must update)")

    _write(list(_STAGED))
    return changed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Bump ScrupleOS version across all carriers")
    ap.add_argument("version", help="new semver, e.g. 1.0.0")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--include-start9", action="store_true")
    args = ap.parse_args(argv)
    changed = bump(args.version, Path(args.root).resolve(), include_start9=args.include_start9)
    print(f"bumped to {args.version}: {', '.join(changed)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
