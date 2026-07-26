#!/usr/bin/env bash
# Install `anyconnect` as a global command on macOS.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$SRC_DIR/anyconnect.py"
BIN="/usr/local/bin/anyconnect"
CFG_DIR="$HOME/.config/anyconnect"
CFG="$CFG_DIR/config.ini"

if [ ! -f "$SRC" ]; then
  echo "error: $SRC not found" >&2; exit 1
fi
chmod +x "$SRC"

# Symlink (so future `git pull` updates apply automatically).
echo "Linking $BIN -> $SRC"
if [ -w "$(dirname "$BIN")" ]; then
  ln -sf "$SRC" "$BIN"
else
  echo "(needs sudo to write /usr/local/bin)"
  sudo ln -sf "$SRC" "$BIN"
fi

# Seed the config on first install only; never overwrite real secrets.
mkdir -p "$CFG_DIR"
if [ ! -f "$CFG" ]; then
  cp "$SRC_DIR/config.example.ini" "$CFG"
  echo "Created $CFG — edit it with your real passwords/secrets."
fi
chmod 600 "$CFG" 2>/dev/null || true

# Verify the Cisco client is present.
if [ -x /opt/cisco/secureclient/bin/vpn ] || [ -x /opt/cisco/anyconnect/bin/vpn ]; then
  echo "Cisco Secure Client found."
else
  echo "warning: Cisco Secure Client 'vpn' not found under /opt/cisco — install it first." >&2
fi

echo "Done. Try:  anyconnect list   then   anyconnect <profile>"
