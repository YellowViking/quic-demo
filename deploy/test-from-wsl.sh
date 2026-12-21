#!/bin/bash
# End-to-end test from this machine (run inside WSL or Linux): starts a
# temporary Hysteria client, sends TCP and UDP traffic through the server,
# then cleans up.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. <(tr -d '\r' < "$here/config.env")
work="$(mktemp -d)"; cd "$work"
cleanup() { [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT

curl -fsSL -o hysteria https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-amd64 || { echo "client download failed"; exit 1; }
chmod +x hysteria

# Fetch the connection link straight into the config; it is never printed.
uri="$(ssh -o BatchMode=yes -o LogLevel=ERROR "$HY_SSH" cat /etc/hysteria/client-uri.txt)" || { echo "could not read the link"; exit 1; }
cat > client.yaml <<EOF
server: $uri
socks5:
  listen: 127.0.0.1:11080
udpForwarding:
  - listen: 127.0.0.1:15353
    remote: 1.1.1.1:53
    timeout: 20s
EOF

./hysteria client -c client.yaml > client.log 2>&1 &
pid=$!
for i in $(seq 1 20); do grep -q 'connected to server' client.log && break; sleep 0.5; done
echo "== client log"
sed -e 's/\x1b\[[0-9;]*m//g' -e 's#hysteria2://[^@]*@#hysteria2://<password>@#g' client.log | cut -c1-200 | head -12

echo "== TCP through the proxy"
direct="$(curl -s --max-time 10 https://www.cloudflare.com/cdn-cgi/trace | grep '^ip=')"
proxied="$(curl -s --max-time 15 --socks5-hostname 127.0.0.1:11080 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|http|tls)=')"
echo "$proxied" | tr '\n' ' '; echo
pip="$(echo "$proxied" | grep '^ip=')"
if [ -z "$pip" ]; then echo "RESULT tcp: FAILED (no reply through the proxy)"
elif [ "$pip" = "$direct" ]; then echo "RESULT tcp: reply received, but the exit IP equals this machine's direct IP"
else echo "RESULT tcp: OK, traffic exits from the server ($pip), different from this machine's own address"; fi

echo "== UDP through the proxy (a DNS query for example.com sent to 1.1.1.1:53)"
python3 - <<'PY'
import socket, struct
q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b'\x07example\x03com\x00' + b'\x00\x01\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(8)
try:
    s.sendto(q, ('127.0.0.1', 15353))
    data, _ = s.recvfrom(2048)
    ident, flags, qd, an = struct.unpack('>HHHH', data[:8])
    ok = ident == 0x1234 and (flags & 0x8000) and (flags & 0xF) == 0 and an > 0
    print(f"RESULT udp: {'OK' if ok else 'unexpected reply'}, {len(data)} bytes, {an} answer record(s)")
except Exception as e:
    print("RESULT udp: FAILED,", e)
PY

echo "== masquerade (plain HTTP/3 request without the password)"
if curl --version | grep -qi 'HTTP3'; then
  curl -s -o /dev/null --http3-only --max-time 10 -w "HTTP/3 GET https://$HY_DOMAIN/ -> %{http_code}\n" "https://$HY_DOMAIN/" || echo "HTTP/3 request failed"
else
  echo "skipped: this curl has no HTTP/3 support"
fi
