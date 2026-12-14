#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${ROOT_DIR}/.venv"
UNIT_DIR="${HOME}/.config/systemd/user"
INSTALL_UNITS=0

for arg in "$@"; do
  case "$arg" in
    --with-systemd) INSTALL_UNITS=1 ;;
    -h|--help)
      echo "Usage: ./install.sh [--with-systemd]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

PY_BIN="$(command -v python3 || true)"
if [ -z "${PY_BIN}" ]; then
  echo "python3 (>= 3.11) is required." >&2
  exit 1
fi

"${PY_BIN}" -c 'import sys; assert sys.version_info >= (3, 11), "Python 3.11+ required"'

write_shim() {
  rm -rf "${VENV_DIR}"
  mkdir -p "${VENV_DIR}/bin"
  cat > "${VENV_DIR}/bin/scruple-os" <<EOF
#!/usr/bin/env bash
PYTHONPATH="${ROOT_DIR}\${PYTHONPATH:+:\$PYTHONPATH}" exec "${PY_BIN}" -m scruple_os "\$@"
EOF
  chmod +x "${VENV_DIR}/bin/scruple-os"
  echo "[scruple-os] Using zero-dependency system Python wrapper at ${VENV_DIR}/bin/scruple-os"
}

echo "[scruple-os] Preparing ${VENV_DIR}..."
if "${PY_BIN}" -m venv "${VENV_DIR}" 2>/dev/null && [ -x "${VENV_DIR}/bin/pip" ]; then
  if "${VENV_DIR}/bin/pip" install --quiet --no-build-isolation --no-deps -e "${ROOT_DIR}" 2>/dev/null \
     || "${VENV_DIR}/bin/pip" install --quiet -e "${ROOT_DIR}" 2>/dev/null; then
    echo "[scruple-os] Installed editable package into ${VENV_DIR}."
  else
    echo "[scruple-os] pip editable install unavailable offline; falling back to zero-dep wrapper."
    write_shim
  fi
else
  echo "[scruple-os] python3-venv/ensurepip unavailable; falling back to zero-dep wrapper."
  write_shim
fi

if [ "${INSTALL_UNITS}" -eq 1 ]; then
  mkdir -p "${UNIT_DIR}"
  for u in scruple-os-server.service scruple-os-collector.service scruple-os-collector.timer; do
    "${PY_BIN}" -c 'import pathlib, sys; src, dst, root = sys.argv[1:4]; pathlib.Path(dst).write_text(pathlib.Path(src).read_text(encoding="utf-8").replace("__SCRUPLE_OS_DIR__", root), encoding="utf-8")' \
      "${ROOT_DIR}/deploy/systemd/${u}" "${UNIT_DIR}/${u}" "${ROOT_DIR}"
  done
  systemctl --user daemon-reload
  echo "[scruple-os] Installed systemd user units into ${UNIT_DIR}."
  echo "  Enable with: systemctl --user enable --now scruple-os-server.service scruple-os-collector.timer"
fi

echo ""
echo "[scruple-os] Install complete."
echo "Next steps:"
echo "  1. Run setup wizard:  ${VENV_DIR}/bin/scruple-os init"
echo "  2. Check config:      ${VENV_DIR}/bin/scruple-os check-config --config scruple-os.toml"
echo "  3. Collect telemetry: ${VENV_DIR}/bin/scruple-os collect --watch 60 --config scruple-os.toml"
echo "  4. Start dashboard:   ${VENV_DIR}/bin/scruple-os serve --config scruple-os.toml"
