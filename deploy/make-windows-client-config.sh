#!/bin/bash
# Run inside WSL. Writes the Windows client's config, pulling the connection
# link from the server directly into the file so it is never printed.
# Optional argument: where to write it (default: %USERPROFILE%\hysteria\client.yaml).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. <(tr -d '\r' < "$here/config.env")
if [ $# -ge 1 ]; then out="$1"; else
  profile="$(powershell.exe -NoProfile -Command '$env:USERPROFILE' | tr -d '\r')"
  out="$(wslpath "$profile")/hysteria/client.yaml"
fi
uri="$(ssh -o BatchMode=yes -o LogLevel=ERROR "$HY_SSH" cat /etc/hysteria/client-uri.txt)"
cat > "$out" <<EOF
# Hysteria 2 client: local SOCKS5 proxy on 127.0.0.1:1080
server: $uri

# Connect on first use, so starting at login works before the network is up.
lazy: true

socks5:
  listen: 127.0.0.1:1080
EOF
echo "wrote $out ($(wc -l < "$out") lines)"
