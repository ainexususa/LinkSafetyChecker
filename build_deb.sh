#!/usr/bin/env bash
set -euo pipefail

PKG_NAME="link-safety-checker"
VERSION="2.5.0"
ARCH="amd64"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_SRC="${ROOT_DIR}/dist/LinkSafetyChecker"
STAGE_DIR="$(mktemp -d)"
OUT_DEB="${ROOT_DIR}/dist/${PKG_NAME}_${VERSION}_${ARCH}.deb"

test -f "$BIN_SRC" || { echo "Missing $BIN_SRC"; exit 1; }

mkdir -p "${STAGE_DIR}/DEBIAN" "${STAGE_DIR}/usr/bin" "${STAGE_DIR}/usr/share/applications"
cp "$BIN_SRC" "${STAGE_DIR}/usr/bin/link-safety-checker"
chmod 0755 "${STAGE_DIR}/usr/bin/link-safety-checker"

cat <<'CONTROL' > "${STAGE_DIR}/DEBIAN/control"
Package: link-safety-checker
Version: 2.5.0
Section: utils
Priority: optional
Architecture: amd64
Maintainer: AI Nexus USA <ainexususa@proton.me>
Description: Link Safety Checker desktop GUI and CLI
CONTROL

cat <<'DESKTOP' > "${STAGE_DIR}/usr/share/applications/link-safety-checker.desktop"
[Desktop Entry]
Type=Application
Name=Link Safety Checker
Exec=/usr/bin/link-safety-checker
Terminal=false
Categories=Utility;
DESKTOP

dpkg-deb --build --root-owner-group "$STAGE_DIR" "$OUT_DEB"
rm -rf "$STAGE_DIR"
echo "Built $OUT_DEB"
