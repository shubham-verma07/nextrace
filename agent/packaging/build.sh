#!/usr/bin/env bash
# Build NexTrace agent release artifacts into agent/dist/:
#   nextrace-agent-linux-amd64, nextrace-agent-linux-arm64, nextrace-agent.exe (windows amd64)
#   nextrace-agent_<ver>_amd64.deb, nextrace-agent_<ver>_arm64.deb   (dpkg-deb)
#   NexTraceAgentSetup-x64.msi                                      (wixl here, or WiX 3 candle/light on Windows)
#
# Usage: VERSION=1.0.0 [RELEASE_PUB=keys/release.pub] packaging/build.sh
# RELEASE_PUB (from "nextrace-release keygen") is compiled in as the trusted update key and shipped as update-keys.
# Without it the agent refuses all automatic updates, which is safe.
# Signing: Authenticode-sign nextrace-agent.exe BEFORE building the MSI and the MSI afterwards (signtool, on Windows);
# then sign the release manifest with "nextrace-release manifest". This script does neither.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${VERSION:-1.0.0}"
DIST="${DIST:-dist}"
export GOTOOLCHAIN=local CGO_ENABLED=0
mkdir -p "$DIST"

KEYS=""
if [ -n "${RELEASE_PUB:-}" ]; then
  KEYS="$(tr -d '[:space:]' < "$RELEASE_PUB")"
fi
LDFLAGS="-s -w -X nextrace/agent/internal/agent.Version=${VERSION} -X nextrace/agent/internal/update.TrustedKeys=${KEYS}"

echo "== go test"
go test ./... >/dev/null

for arch in amd64 arm64; do
  echo "== linux/$arch"
  GOOS=linux GOARCH=$arch go build -trimpath -ldflags "$LDFLAGS" -o "$DIST/nextrace-agent-linux-$arch" ./cmd/nextrace-agent
done
echo "== windows/amd64"
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" -o "$DIST/nextrace-agent.exe" ./cmd/nextrace-agent
echo "== release tool"
go build -trimpath -o "$DIST/nextrace-release" ./cmd/nextrace-release

# ------------------------------------------------------------------ .deb
for arch in amd64 arm64; do
  root="$(mktemp -d)"
  chmod 0755 "$root"
  install -D -m 0755 "$DIST/nextrace-agent-linux-$arch" "$root/usr/bin/nextrace-agent"
  install -D -m 0644 packaging/linux/nextrace-agent.service "$root/lib/systemd/system/nextrace-agent.service"
  install -D -m 0644 packaging/linux/README "$root/usr/share/doc/nextrace-agent/README"
  install -D -m 0644 packaging/linux/copyright "$root/usr/share/doc/nextrace-agent/copyright"
  install -d -m 0755 "$root/DEBIAN"
  if [ -n "$KEYS" ]; then
    install -D -m 0644 /dev/null "$root/etc/nextrace-agent/update-keys"
    echo "$KEYS" > "$root/etc/nextrace-agent/update-keys"
    echo "/etc/nextrace-agent/update-keys" > "$root/DEBIAN/conffiles"
  fi
  for s in postinst prerm postrm; do install -m 0755 "packaging/linux/$s" "$root/DEBIAN/$s"; done
  size=$(du -sk "$root" --exclude=DEBIAN | cut -f1)
  cat > "$root/DEBIAN/control" <<CTRL
Package: nextrace-agent
Version: ${VERSION}
Architecture: ${arch}
Maintainer: NexTrace administrators <root@localhost>
Installed-Size: ${size}
Depends: adduser, systemd
Section: net
Priority: optional
Description: NexTrace endpoint agent
 Measures this computer's network interface counters and per-application
 socket bytes, classifies traffic as Internet, LAN or VPN from the routing
 table, and reports it to a NexTrace server over HTTPS. Outbound connections
 only; no remote command execution; no browsing history, keystrokes,
 screenshots or file contents are collected.
CTRL
  dpkg-deb --root-owner-group -Zxz --build "$root" "$DIST/nextrace-agent_${VERSION}_${arch}.deb" >/dev/null
  rm -rf "$root"
  echo "== $DIST/nextrace-agent_${VERSION}_${arch}.deb"
done

# ------------------------------------------------------------------ .msi
if command -v wixl >/dev/null; then
  tmp="$(mktemp -d)"
  # wixl does not support component conditions; see the comment in the .wxs
  sed '/<Condition>/d' packaging/windows/nextrace-agent.wxs > "$tmp/agent.wxs"
  wixl -a x64 -D Version="${VERSION%%-*}" -D BinDir="$PWD/$DIST" -o "$DIST/NexTraceAgentSetup-x64.msi" "$tmp/agent.wxs"
  rm -rf "$tmp"
  echo "== $DIST/NexTraceAgentSetup-x64.msi (UNSIGNED)"
else
  echo "== wixl not found: build the MSI on Windows with packaging/windows/build-msi.ps1"
fi
(cd "$DIST" && sha256sum nextrace-agent* NexTraceAgentSetup-x64.msi 2>/dev/null > SHA256SUMS)
echo "done: $DIST"
