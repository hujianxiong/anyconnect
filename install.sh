#!/usr/bin/env bash
# Build and install `anyconnect` from source on macOS. For distribution to
# other Macs use ./build-pkg.sh instead, which produces a signable .pkg.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="/usr/local/bin/anyconnect"
CFG="$HOME/.anyconnectconfig.ini"

if ! command -v go >/dev/null 2>&1; then
  echo "error: Go is required to build from source. Install Go, or use the .pkg" >&2
  echo "       produced by ./build-pkg.sh, which needs no toolchain to install." >&2
  exit 1
fi

echo "Building anyconnect"
VERSION="$(git -C "$SRC_DIR" describe --tags --always --dirty 2>/dev/null || echo dev)"
( cd "$SRC_DIR" && CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" -o "$SRC_DIR/anyconnect" . )

echo "Installing $BIN"
if [ -w "$(dirname "$BIN")" ]; then
  install -m 0755 "$SRC_DIR/anyconnect" "$BIN"
else
  echo "(needs sudo to write /usr/local/bin)"
  sudo install -m 0755 "$SRC_DIR/anyconnect" "$BIN"
fi

# Seed the config on first install only; never overwrite real secrets.
# This must be the path the binary actually reads: $ANYCONNECT_CONFIG, then
# ~/.anyconnectconfig.ini, then ./config.ini.
if [ ! -f "$CFG" ]; then
  cp "$SRC_DIR/config.example.ini" "$CFG"
  echo "Created $CFG — edit it with your real passwords/secrets."
fi
chmod 600 "$CFG" 2>/dev/null || true

if [ -x /opt/cisco/secureclient/bin/vpn ] || [ -x /opt/cisco/anyconnect/bin/vpn ]; then
  echo "Cisco Secure Client found."
else
  echo "warning: Cisco Secure Client 'vpn' not found under /opt/cisco — install it first." >&2
fi

echo "Done. Try:  anyconnect list   then   anyconnect <profile>"
