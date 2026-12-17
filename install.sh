#!/bin/sh
# Install `anyconnect` from a GitHub release into your home directory.
# No administrator rights, no .pkg, no Go toolchain:
#
#   curl -fsSL https://raw.githubusercontent.com/hujianxiong/anyconnect/main/install.sh | sh
#
# Settings (environment variables):
#   ANYCONNECT_VERSION   release tag to install, e.g. v1.2.0 (default: latest)
#   ANYCONNECT_BIN_DIR   where to put the binary (default: ~/.local/bin)
#   ANYCONNECT_DOWNLOAD  base URL of the release files, for a mirror or a test
#
# To build from a source checkout instead:  go build -o anyconnect .
set -eu

REPO="hujianxiong/anyconnect"
VERSION="${ANYCONNECT_VERSION:-latest}"
BIN_DIR="${ANYCONNECT_BIN_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Darwin ] || fail "this installer is for macOS; on Windows use install.ps1 (see README)."

case "$(uname -m)" in
arm64) arch=arm64 ;;
x86_64)
	# A shell running under Rosetta reports x86_64 on Apple silicon; prefer
	# the native build there.
	if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
		arch=arm64
	else
		arch=amd64
	fi
	;;
*) fail "unsupported CPU architecture: $(uname -m)" ;;
esac

asset="anyconnect_darwin_${arch}.tar.gz"
if [ -n "${ANYCONNECT_DOWNLOAD:-}" ]; then
	base="${ANYCONNECT_DOWNLOAD%/}"
elif [ "$VERSION" = latest ]; then
	base="https://github.com/$REPO/releases/latest/download"
else
	base="https://github.com/$REPO/releases/download/$VERSION"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading $asset ($VERSION)"
curl -fsSL -o "$tmp/$asset" "$base/$asset" ||
	fail "download failed: $base/$asset"
curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt" ||
	fail "download failed: $base/checksums.txt"

say "Verifying checksum"
(
	cd "$tmp"
	grep "  $asset\$" checksums.txt >asset.sha256 ||
		fail "$asset is not listed in checksums.txt"
	shasum -a 256 -c asset.sha256 >/dev/null 2>&1 ||
		fail "checksum mismatch for $asset"
)

mkdir -p "$tmp/x" "$BIN_DIR"
tar -xzf "$tmp/$asset" -C "$tmp/x"
install -m 0755 "$tmp/x/anyconnect" "$BIN_DIR/anyconnect"
# curl does not set the quarantine flag; clear it anyway in case a proxy or
# security tool added one, so Gatekeeper does not block the first run.
xattr -d com.apple.quarantine "$BIN_DIR/anyconnect" 2>/dev/null || true

say "Installed $BIN_DIR/anyconnect ($("$BIN_DIR/anyconnect" --version))"

# Seed ~/.anyconnectconfig.ini on first install only; init never overwrites.
"$BIN_DIR/anyconnect" init

if [ ! -x /opt/cisco/secureclient/bin/vpn ] && [ ! -x /opt/cisco/anyconnect/bin/vpn ]; then
	say "warning: Cisco Secure Client 'vpn' not found under /opt/cisco — install it first." >&2
fi

case ":$PATH:" in
*":$BIN_DIR:"*) ;;
*)
	rc="$HOME/.zshrc"
	case "${SHELL:-}" in */bash) rc="$HOME/.bash_profile" ;; esac
	say ""
	say "$BIN_DIR is not on your PATH. Add it with:"
	say "  echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> $rc && . $rc"
	;;
esac

say ""
say "Next: edit ~/.anyconnectconfig.ini, then run  anyconnect list  and  anyconnect <profile>"
