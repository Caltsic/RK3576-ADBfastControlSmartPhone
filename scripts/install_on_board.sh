#!/usr/bin/env bash
set -euo pipefail

# Non-destructive user-level install on TaishanPi 3M (RK3576) as non-root `lckfb`.
# Reuses existing /usr/local/bin/adb, udev rules, python3-pil, and gcc without apt changes.

if [ "$(id -u)" -eq 0 ]; then
    echo "ERROR: scripts/install_on_board.sh must run as non-root user (e.g. lckfb), not root." >&2
    exit 2
fi

REGISTER_MCP=1
for arg in "$@"; do
    case "${arg}" in
        --no-mcp)
            REGISTER_MCP=0
            ;;
        -h|--help)
            echo "Usage: $0 [--no-mcp]"
            echo "  --no-mcp  Skip registering tspi_phone MCP server in agy CLI"
            exit 0
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            exit 2
            ;;
    esac
done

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

# Pre-generate pure-Python zero-idle fastui DEX cache
python3 -c "from tspi_phone.fastui_dex import ensure_local_fastui_dex; p = ensure_local_fastui_dex(); print('fastui:', p)" || true

# Ensure ~/.local/bin is in PATH notice
echo "Installed tspi-phone -> ${BIN_DIR}/tspi-phone (src: ${REPO_DIR}/src)"
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *) echo "NOTE: add ${BIN_DIR} to PATH (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\")" ;;
esac

# Register idempotently in agy MCP if agy CLI is installed (disable with --no-mcp)
if [ "${REGISTER_MCP}" -eq 1 ] && command -v agy >/dev/null 2>&1; then
    if agy mcp add --env ADB_LOCAL_TRANSPORT_MAX_PORT=0 tspi_phone "${BIN_DIR}/tspi-phone" mcp </dev/null >/dev/null 2>&1; then
        echo "Registered MCP server 'tspi_phone' in agy (${BIN_DIR}/tspi-phone mcp)"
        if [ -f "${REPO_DIR}/docs/mcp_instructions.md" ] && [ -d "${HOME}/.gemini/antigravity-cli" ]; then
            AGY_MCP_DIR="${HOME}/.gemini/antigravity-cli/mcp/tspi_phone"
            mkdir -p "${AGY_MCP_DIR}"
            install -m 644 "${REPO_DIR}/docs/mcp_instructions.md" "${AGY_MCP_DIR}/instructions.md"
        fi
    else
        echo "WARNING: failed to register 'tspi_phone' in agy; run manually: agy mcp add --env ADB_LOCAL_TRANSPORT_MAX_PORT=0 tspi_phone ${BIN_DIR}/tspi-phone mcp" >&2
    fi
elif command -v agy >/dev/null 2>&1; then
    echo "Skipped agy MCP registration (--no-mcp). Register manually with: agy mcp add --env ADB_LOCAL_TRANSPORT_MAX_PORT=0 tspi_phone ${BIN_DIR}/tspi-phone mcp"
fi
