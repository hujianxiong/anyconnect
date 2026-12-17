#!/usr/bin/env bash
# Build the release archives into ./dist:
#
#   anyconnect_darwin_{arm64,amd64}.tar.gz   (for install.sh)
#   anyconnect_windows_{amd64,arm64}.zip     (for install.ps1)
#   checksums.txt                            (SHA-256 of all of the above)
#
#   scripts/dist.sh 1.3.0
#
# Pure Go with CGO off, so every target cross-compiles from one machine, macOS
# or Linux. With CGO off Go links internally, and its own linker writes the
# ad-hoc code signature Apple silicon requires, whatever the build host is.
# Needs go, zip, tar and shasum.
set -euo pipefail

VERSION="${1:?usage: scripts/dist.sh <version>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
LDFLAGS="-s -w -X main.version=$VERSION"

rm -rf "$DIST"
mkdir -p "$DIST"
cd "$ROOT"

for target in darwin/arm64 darwin/amd64 windows/amd64 windows/arm64; do
	os="${target%/*}" arch="${target#*/}"
	name="anyconnect_${os}_${arch}"
	stage="$DIST/$name"
	exe=anyconnect
	[ "$os" = windows ] && exe=anyconnect.exe
	mkdir -p "$stage"
	CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
		-ldflags "$LDFLAGS" -o "$stage/$exe" .
	cp config.example.ini README.md "$stage/"
	if [ "$os" = windows ]; then
		(cd "$stage" && zip -q -X "$DIST/$name.zip" ./*)
	else
		tar -C "$stage" -czf "$DIST/$name.tar.gz" .
	fi
	rm -rf "$stage"
done

cp install.sh install.ps1 "$DIST/"
(cd "$DIST" && shasum -a 256 ./*.tar.gz ./*.zip install.sh install.ps1 |
	sed 's#  \./#  #' > checksums.txt)
cat "$DIST/checksums.txt"
