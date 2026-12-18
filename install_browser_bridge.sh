#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_NAME="com.ainexususa.linksafetychecker"
EXT_ID="${1:-}"
REGISTER_SCHEME="${2:-}"

if [[ -z "$EXT_ID" ]]; then
  echo "Usage: $0 <CHROME_EXTENSION_ID> [--register-scheme]"
  echo "Tip: Load ~/urlcheck-cli/browser_extension unpacked in chrome://extensions first, copy its ID, then re-run."
  echo "Generating PNG icons now so the extension loads cleanly..."
fi

# Generate valid 16/48/128 PNG icons using pure Python stdlib (zero Pillow needed)
python3 - <<PY
import struct, zlib
from pathlib import Path

out_dir = Path("${APP_DIR}/browser_extension/icons")
out_dir.mkdir(parents=True, exist_ok=True)

def chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

def write_icon(size: int) -> None:
    rows = []
    cx = (size - 1) / 2.0
    for y in range(size):
        row = bytearray([0])  # filter type 0
        ny = y / max(1, size - 1)
        for x in range(size):
            nx = abs(x - cx) / max(1.0, cx)
            in_shield = (0.08 <= ny <= 0.92) and (nx <= (0.82 if ny < 0.55 else 0.82 * (1.0 - (ny - 0.55) / 0.42)))
            in_check = (
                abs((ny - 0.54) - (x / max(1, size - 1) - 0.36) * 0.95) < 0.09 and 0.25 <= x / max(1, size - 1) <= 0.43 and ny <= 0.65
            ) or (
                abs((ny - 0.63) + (x / max(1, size - 1) - 0.42) * 1.15) < 0.09 and 0.40 <= x / max(1, size - 1) <= 0.74
            )
            if in_check and in_shield:
                row.extend((255, 255, 255, 255))
            elif in_shield:
                row.extend((37, 99, 235, 255))
            else:
                row.extend((0, 0, 0, 0))
        rows.append(bytes(row))
    raw = b"".join(rows)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
    (out_dir / f"icon{size}.png").write_bytes(png)

for s in (16, 48, 128):
    write_icon(s)
print("Generated extension PNG icons in", out_dir)
PY

# Create wrapper script so browsers always invoke the .venv Python
WRAPPER="${APP_DIR}/run_native_host.sh"
cat <<WEOF > "$WRAPPER"
#!/usr/bin/env bash
exec "${APP_DIR}/.venv/bin/python" "${APP_DIR}/native_host.py" "\$@"
WEOF
chmod +x "$WRAPPER"

if [[ -n "$EXT_ID" ]]; then
  CHROME_DIRS=(
    "${HOME}/.config/google-chrome/NativeMessagingHosts"
    "${HOME}/.config/chromium/NativeMessagingHosts"
    "${HOME}/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
    "${HOME}/.config/microsoft-edge/NativeMessagingHosts"
  )
  for dir in "${CHROME_DIRS[@]}"; do
    mkdir -p "$dir"
    cat <<JEOF > "${dir}/${HOST_NAME}.json"
{
  "name": "${HOST_NAME}",
  "description": "Link Safety Checker local scanner bridge",
  "path": "${WRAPPER}",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://${EXT_ID}/"
  ]
}
JEOF
    echo "Registered Chromium host manifest: ${dir}/${HOST_NAME}.json"
  done

  FF_DIR="${HOME}/.mozilla/native-messaging-hosts"
  mkdir -p "$FF_DIR"
  cat <<FEOF > "${FF_DIR}/${HOST_NAME}.json"
{
  "name": "${HOST_NAME}",
  "description": "Link Safety Checker local scanner bridge",
  "path": "${WRAPPER}",
  "type": "stdio",
  "allowed_extensions": [
    "linksafetychecker@ainexususa.local"
  ]
}
FEOF
  echo "Registered Firefox host manifest: ${FF_DIR}/${HOST_NAME}.json"
fi

if [[ "$REGISTER_SCHEME" == "--register-scheme" || "$EXT_ID" == "--register-scheme" ]]; then
  DESKTOP_DIR="${HOME}/.local/share/applications"
  mkdir -p "$DESKTOP_DIR"
  cat <<DEOF > "${DESKTOP_DIR}/link-safety-checker.desktop"
[Desktop Entry]
Name=Link Safety Checker
Comment=Check suspicious links locally (with Tor & History)
Exec=${APP_DIR}/.venv/bin/python ${APP_DIR}/urlcheck_gui.py --url %u
Type=Application
Terminal=false
Categories=Network;Security;Utility;
MimeType=x-scheme-handler/urlcheck;
DEOF
  if command -v xdg-mime >/dev/null 2>&1; then
    xdg-mime default link-safety-checker.desktop x-scheme-handler/urlcheck
  fi
  echo "Registered desktop launcher & urlcheck:// handler."
fi
