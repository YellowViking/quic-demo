#!/bin/bash
# Installs the Hysteria 2 client on macOS:
#   - a SOCKS5 proxy on 127.0.0.1:1080 that starts at login (a launchd agent)
#   - a menu bar icon to start and stop it (needs the Xcode command line tools)
# Run from this folder:  bash install.sh
# Safe to re-run; it keeps an existing client.yaml.
set -euo pipefail

[ "$(uname)" = Darwin ] || { echo "This installer is for macOS."; exit 1; }

here="$(cd "$(dirname "$0")" && pwd)"
app="$HOME/Library/Application Support/Hysteria"
agents="$HOME/Library/LaunchAgents"
domain="gui/$(id -u)"
mkdir -p "$app" "$agents"

case "$(uname -m)" in
  arm64)  asset=hysteria-darwin-arm64 ;;
  x86_64) asset=hysteria-darwin-amd64 ;;
  *) echo "Unsupported CPU: $(uname -m)"; exit 1 ;;
esac

echo "== download ($asset)"
base=https://github.com/apernet/hysteria/releases/latest/download
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/hysteria" "$base/$asset"
curl -fsSL -o "$tmp/hashes.txt" "$base/hashes.txt"
want="$(grep -E "[ /*]$asset\$" "$tmp/hashes.txt" | awk '{print $1}' | head -1)"
got="$(shasum -a 256 "$tmp/hysteria" | awk '{print $1}')"
if [ -z "$want" ] || [ "$want" != "$got" ]; then echo "Checksum mismatch; nothing installed."; exit 1; fi
echo "sha256 verified: $got"

# Stop a running copy before replacing the binary.
launchctl bootout "$domain/org.hysteria.tray" 2>/dev/null || true
launchctl bootout "$domain/org.hysteria.client" 2>/dev/null || true
install -m 755 "$tmp/hysteria" "$app/hysteria"

echo "== config"
if [ -f "$app/client.yaml" ]; then
  echo "keeping existing client.yaml"
else
  read -r -s -p "Paste your hysteria2:// link (hidden): " uri; echo
  case "$uri" in hysteria2://*@*) ;; *) echo "That does not look like a hysteria2:// link."; exit 1 ;; esac
  (umask 077; cat > "$app/client.yaml" <<EOF
# Hysteria 2 client: local SOCKS5 proxy on 127.0.0.1:1080
server: $uri

# Connect on first use, so starting at login works before the network is up.
lazy: true

socks5:
  listen: 127.0.0.1:1080
EOF
  )
fi

if lsof -nP -iTCP:1080 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "Port 1080 is already in use by another program; stop it first:"; lsof -nP -iTCP:1080 -sTCP:LISTEN; exit 1
fi

echo "== proxy agent (starts at login)"
cat > "$agents/org.hysteria.client.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>org.hysteria.client</string>
  <key>ProgramArguments</key>
  <array>
    <string>$app/hysteria</string>
    <string>client</string>
    <string>-c</string>
    <string>$app/client.yaml</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>StandardErrorPath</key><string>$app/client.log</string>
  <key>StandardOutPath</key><string>$app/client.log</string>
</dict>
</plist>
EOF
launchctl bootstrap "$domain" "$agents/org.hysteria.client.plist"

echo "== menu bar icon"
if xcode-select -p >/dev/null 2>&1 && command -v swiftc >/dev/null 2>&1; then
  swiftc -swift-version 5 -O -o "$app/HysteriaTray" "$here/tray.swift"
  cat > "$agents/org.hysteria.tray.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>org.hysteria.tray</string>
  <key>ProgramArguments</key>
  <array><string>$app/HysteriaTray</string></array>
  <key>RunAtLoad</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
</dict>
</plist>
EOF
  launchctl bootstrap "$domain" "$agents/org.hysteria.tray.plist"
  echo "menu bar icon started: look for an H near the clock"
else
  echo "skipped: the Xcode command line tools are not installed."
  echo "The proxy still runs. For the icon, run 'xcode-select --install' and then this script again."
fi

echo "== test"
sleep 2
if ip="$(curl -s --max-time 15 --socks5-hostname 127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace | grep '^ip=')"; then
  echo "OK: traffic through socks5://127.0.0.1:1080 exits from $ip"
else
  echo "No reply through the proxy. See $app/client.log"
  exit 1
fi
