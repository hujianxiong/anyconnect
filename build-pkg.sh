#!/usr/bin/env bash
# Build a self-contained macOS .pkg installer for `anyconnect` (Go binary).
#
#   ./build-pkg.sh [version]
#
# Produces ./anyconnect-<version>.pkg which installs:
#   /usr/local/bin/anyconnect                       (universal native binary)
#   /usr/local/share/anyconnect/config.example.ini  (config template)
#
# The binary has ZERO runtime dependencies (no Python needed).
#
# Optional signing + notarization (required for distribution to other Macs;
# Gatekeeper blocks unsigned native binaries):
#   SIGN_APP="Developer ID Application: Your Name (TEAMID)" \
#   SIGN_INSTALLER="Developer ID Installer: Your Name (TEAMID)" \
#   NOTARY_PROFILE="my-notary-profile" \
#   ./build-pkg.sh 1.0.0
# (NOTARY_PROFILE is saved via `xcrun notarytool store-credentials`.)
set -euo pipefail

VERSION="${1:-1.0.0}"
IDENTIFIER="com.hujianxiong.anyconnect"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="$ROOT/build"
PAYLOAD="$BUILD/payload"
SCRIPTS="$BUILD/scripts"
RES="$BUILD/resources"
OUT="$ROOT/anyconnect-$VERSION.pkg"

echo ">> cleaning"
rm -rf "$BUILD"
mkdir -p "$PAYLOAD/usr/local/bin" "$PAYLOAD/usr/local/share/anyconnect" \
         "$SCRIPTS" "$RES"

echo ">> compiling universal binary (arm64 + x86_64)"
LDFLAGS="-s -w -X main.version=$VERSION"
CGO_ENABLED=0 GOARCH=arm64 go build -trimpath -ldflags "$LDFLAGS" \
  -o "$BUILD/anyconnect.arm64" .
CGO_ENABLED=0 GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" \
  -o "$BUILD/anyconnect.amd64" .
lipo -create -output "$PAYLOAD/usr/local/bin/anyconnect" \
  "$BUILD/anyconnect.arm64" "$BUILD/anyconnect.amd64"
chmod 0755 "$PAYLOAD/usr/local/bin/anyconnect"
file "$PAYLOAD/usr/local/bin/anyconnect"

install -m 0644 "$ROOT/config.example.ini" \
        "$PAYLOAD/usr/local/share/anyconnect/config.example.ini"

if [ -n "${SIGN_APP:-}" ]; then
  echo ">> codesign binary"
  codesign --force --options runtime --timestamp \
    --sign "$SIGN_APP" "$PAYLOAD/usr/local/bin/anyconnect"
fi

echo ">> preinstall check"
cat > "$SCRIPTS/preinstall" <<'SH'
#!/bin/bash
if [ ! -x /opt/cisco/secureclient/bin/vpn ] && \
   [ ! -x /opt/cisco/anyconnect/bin/vpn ]; then
  echo "anyconnect: Cisco Secure Client not found under /opt/cisco." >&2
fi
exit 0
SH
chmod +x "$SCRIPTS/preinstall"

echo ">> installer text"
cat > "$RES/welcome.txt" <<TXT
This installs the 'anyconnect' command — it auto-connects Cisco Secure Client
VPN from a profile. The binary is self-contained (no Python or other runtime).
TXT
cat > "$RES/conclusion.txt" <<TXT
Installed:  /usr/local/bin/anyconnect

Next steps:
  1) anyconnect init                 (creates ~/.anyconnectconfig.ini)
  2) edit ~/.anyconnectconfig.ini    (fill in real passwords/secrets)
  3) anyconnect <profile>            (connect)
TXT

echo ">> pkgbuild"
pkgbuild --root "$PAYLOAD" --scripts "$SCRIPTS" --identifier "$IDENTIFIER" \
  --version "$VERSION" --install-location / "$BUILD/anyconnect-component.pkg"

echo ">> distribution.xml"
cat > "$BUILD/distribution.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>anyconnect</title>
    <welcome file="welcome.txt"/>
    <conclusion file="conclusion.txt"/>
    <options customize="never" require-scripts="false"
             hostArchitectures="arm64,x86_64"/>
    <choices-outline><line choice="default"/></choices-outline>
    <choice id="default" title="anyconnect"><pkg-ref id="$IDENTIFIER"/></choice>
    <pkg-ref id="$IDENTIFIER" version="$VERSION"
             onConclusion="none">anyconnect-component.pkg</pkg-ref>
</installer-gui-script>
XML

echo ">> productbuild"
PB=(--distribution "$BUILD/distribution.xml" --package-path "$BUILD" --resources "$RES")
[ -n "${SIGN_INSTALLER:-}" ] && PB+=(--sign "$SIGN_INSTALLER")
productbuild "${PB[@]}" "$OUT"

if [ -n "${NOTARY_PROFILE:-}" ]; then
  echo ">> notarize + staple"
  xcrun notarytool submit "$OUT" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$OUT"
fi

echo ">> built: $OUT"
[ -n "${SIGN_INSTALLER:-}" ] || echo \
  "   (unsigned — fine for local use; set SIGN_APP/SIGN_INSTALLER/NOTARY_PROFILE for distribution)"
