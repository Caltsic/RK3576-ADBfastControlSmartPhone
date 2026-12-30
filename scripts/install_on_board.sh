#!/usr/bin/env bash
set -euo pipefail

# Non-destructive user-level install on TaishanPi 3M (RK3576) as non-root `lckfb`.
# Reuses existing /usr/local/bin/adb, udev rules, python3-pil, and gcc without apt changes.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
SITE_DIR="$(python3 -c 'import site; print(site.getusersitepackages())')"

mkdir -p "${BIN_DIR}" "${SITE_DIR}"

# Install pure-Python source path via .pth (zero internet/pip wheel dependency needed on board)
printf '%s\n' "${REPO_DIR}/src" > "${SITE_DIR}/tspi_phone.pth"

cat > "${BIN_DIR}/tspi-phone" <<'WRAP'
#!/usr/bin/env python3
import sys
from tspi_phone.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
WRAP
chmod 755 "${BIN_DIR}/tspi-phone"

# Pre-build native arm64 fastcap cache if gcc is available (optional accelerator)
if command -v gcc >/dev/null 2>&1; then
    python3 -c "from tspi_phone.screenshot import ensure_local_fastcap_binary; p = ensure_local_fastcap_binary(); print('fastcap:', p or 'unavailable')" || true
fi

# Ensure ~/.local/bin is in PATH notice
echo "Installed tspi-phone -> ${BIN_DIR}/tspi-phone (src: ${REPO_DIR}/src)"
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *) echo "NOTE: add ${BIN_DIR} to PATH (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\")" ;;
esac

# Optional: register in agy MCP if agy CLI is installed
if command -v agy >/dev/null 2>&1; then
    echo "Tip: register MCP in agy with: agy mcp add tspi_phone ${BIN_DIR}/tspi-phone mcp"
fi
