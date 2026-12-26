#!/usr/bin/env bash
# Development-only: build and smoke-test the Linux bundles inside a throwaway
# Ubuntu 22.04 container (the oldest glibc Tauri 2 targets, so the AppImage
# runs on newer distributions too).
#
# Run from the repository root on a machine with Docker:
#   docker run --rm -v "$PWD:/src:ro" -v "<out-dir>:/out" \
#     -v "<ca-bundle.crt>:/ca/bundle.crt:ro" \
#     ubuntu:22.04 bash /src/scripts/linux-docker-build.sh
# <ca-bundle.crt> is any Mozilla CA bundle (for example /etc/ssl/certs/ca-certificates.crt
# from a Debian or Ubuntu system); it is needed only for the first apt-get update.
#
# The source is mounted read-only and copied inside the container without
# node_modules or target folders, so nothing on the host is modified. Build
# artifacts, logs and screenshots are written to /out. Network access is used
# only while building (apt, Node.js, rustup, crates, npm, and the AppImage
# tooling that the Tauri bundler downloads); the application itself makes no
# network requests.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
OUT=/out
mkdir -p "$OUT"
log() { echo "== $*" | tee -a "$OUT/summary.txt"; }

log "system packages"
# Use the Ubuntu archive over HTTPS (some networks block plain HTTP from
# containers). The base image has no CA bundle, so apt uses one mounted at
# /ca/bundle.crt until the ca-certificates package is installed.
sed -i 's#http://\(archive\|security\).ubuntu.com#https://\1.ubuntu.com#' /etc/apt/sources.list
[ -f /ca/bundle.crt ] && echo 'Acquire::https::CAInfo "/ca/bundle.crt";' > /etc/apt/apt.conf.d/99ca
apt-get update -qq || { apt-get update; exit 1; }
apt-get install -y -qq --no-install-recommends \
  build-essential curl wget file ca-certificates xz-utils pkg-config \
  libwebkit2gtk-4.1-dev libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev \
  xvfb xauth x11-apps x11-utils imagemagick dbus-x11 >/dev/null

log "Node.js 22"
NODE_VER=$(curl -fsSL https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt | grep -o 'node-v22[^ ]*-linux-x64.tar.xz' | head -1)
curl -fsSLO "https://nodejs.org/dist/latest-v22.x/$NODE_VER"
curl -fsSL https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt | grep " $NODE_VER\$" | sha256sum -c - >/dev/null
tar -xJf "$NODE_VER" -C /usr/local --strip-components=1 && rm "$NODE_VER"
log "node $(node --version), npm $(npm --version)"

log "Rust (rustup, minimal profile)"
curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable >/dev/null 2>&1
. "$HOME/.cargo/env"
log "$(rustc --version)"

log "copy source"
mkdir -p /work && cd /src
tar --exclude=./node_modules --exclude=./src-tauri/target --exclude=./src-tauri/fuzz/target \
    --exclude=./dist --exclude=./artifacts --exclude=./coverage -cf - . | tar -xf - -C /work
cd /work

log "npm ci"
npm ci --no-audit --no-fund >/dev/null
log "typecheck"; npm run -s typecheck
log "frontend tests"; npm test 2>&1 | tee "$OUT/npm-test.log" | grep -E "Test Files|Tests " | tee -a "$OUT/summary.txt"

log "backend tests (release profile, shares the build with the bundle step)"
(cd src-tauri && cargo test --release --lib 2>&1 | tee "$OUT/cargo-test.log" | grep -E "^test result" | tee -a "$OUT/summary.txt")

log "tauri build (deb, rpm, AppImage)"
export APPIMAGE_EXTRACT_AND_RUN=1 NO_STRIP=1
npm run -s tauri build > "$OUT/tauri-build.log" 2>&1 || { tail -40 "$OUT/tauri-build.log"; exit 1; }
B=src-tauri/target/release/bundle
cp $B/deb/*.deb $B/rpm/*.rpm $B/appimage/*.AppImage "$OUT/"
cp src-tauri/target/release/tracevault "$OUT/tracevault-linux-x64"
(cd "$OUT" && sha256sum *.deb *.rpm *.AppImage tracevault-linux-x64 | tee -a summary.txt)
(cd "$OUT" && ls -l *.deb *.rpm *.AppImage tracevault-linux-x64 | awk '{print $5, $9}' | tee -a summary.txt)

# Launch smoke test on a virtual X display: the process must stay up, map a
# window titled TraceVault, and render the welcome screen (screenshot saved).
smoke() { # $1 = label, rest = command
  local label=$1; shift
  log "smoke test: $label"
  export HOME_TV=$(mktemp -d)
  Xvfb :99 -screen 0 1400x900x24 >/dev/null 2>&1 & local xpid=$!
  sleep 2
  DISPLAY=:99 HOME=$HOME_TV XDG_CONFIG_HOME=$HOME_TV/.config XDG_DATA_HOME=$HOME_TV/.local/share \
    dbus-run-session -- "$@" > "$OUT/run-$label.log" 2>&1 & local apid=$!
  sleep 20
  local alive=no; kill -0 $apid 2>/dev/null && alive=yes
  local win; win=$(DISPLAY=:99 xwininfo -root -tree 2>/dev/null | grep -c '"TraceVault' || true)
  DISPLAY=:99 import -window root "$OUT/screen-$label.png" 2>/dev/null || true
  log "  $label: process alive=$alive, TraceVault windows=$win, screenshot=screen-$label.png"
  kill $apid 2>/dev/null || true; sleep 1; pkill -f tracevault 2>/dev/null || true
  kill $xpid 2>/dev/null || true; sleep 1
}
smoke binary "$OUT/tracevault-linux-x64"
chmod +x "$OUT"/*.AppImage
smoke appimage "$(ls "$OUT"/*.AppImage)"
log "done"
