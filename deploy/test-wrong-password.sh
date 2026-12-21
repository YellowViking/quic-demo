#!/bin/bash
# Tries to connect with a wrong password (run inside WSL or Linux). Expect a refusal.
here="$(cd "$(dirname "$0")" && pwd)"
. <(tr -d '\r' < "$here/config.env")
work="$(mktemp -d)"; cd "$work"; trap 'rm -rf "$work"' EXIT
curl -fsSL -o hysteria https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-amd64 || { echo "client download failed"; exit 1; }
chmod +x hysteria
cat > client.yaml <<EOF
server: hysteria2://definitely-not-the-password@$HY_DOMAIN:443/?sni=$HY_DOMAIN
socks5:
  listen: 127.0.0.1:11081
EOF
timeout 12 ./hysteria client -c client.yaml 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | cut -c1-220 | head -6
if curl -s --max-time 5 --socks5-hostname 127.0.0.1:11081 https://example.com >/dev/null 2>&1; then echo "RESULT: proxy usable with a wrong password"; else echo "RESULT: no proxy available with a wrong password"; fi
