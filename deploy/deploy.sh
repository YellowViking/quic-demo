#!/bin/bash
# Installs Hysteria 2 on UDP 443 next to Apache (TCP 443). Safe to re-run.
# Does not modify Apache's configuration and does not restart or reload Apache.
set -euo pipefail

# DOMAIN and CERT_DIR come from config.env, via run-remote.sh.
: "${DOMAIN:?run this through run-remote.sh}" "${CERT_DIR:?run this through run-remote.sh}"
CRED_DIR=/etc/hysteria

apache_before="$(systemctl show apache2 -p ActiveEnterTimestamp --value)"

echo "== download"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
base=https://github.com/apernet/hysteria/releases/latest/download
curl -fsSL -o "$tmp/hysteria" "$base/hysteria-linux-amd64"
curl -fsSL -o "$tmp/hashes.txt" "$base/hashes.txt"
want="$(grep -E '[ /*]hysteria-linux-amd64$' "$tmp/hashes.txt" | awk '{print $1}' | head -1)"
got="$(sha256sum "$tmp/hysteria" | awk '{print $1}')"
if [ -z "$want" ] || [ "$want" != "$got" ]; then
  echo "checksum mismatch or unknown hashes.txt format; aborting"; head -5 "$tmp/hashes.txt"; exit 1
fi
echo "sha256 verified: $got"
install -m 755 "$tmp/hysteria" /usr/local/bin/hysteria
/usr/local/bin/hysteria version 2>/dev/null | grep -E '^Version|^Platform|^Architecture' || true

echo "== user and config"
id hysteria >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin hysteria
install -d -m 750 -o root -g hysteria /etc/hysteria
if [ -f /etc/hysteria/password ]; then
  password="$(cat /etc/hysteria/password)"; echo "keeping existing password"
else
  password="$(openssl rand -hex 16)"
  (umask 077; printf '%s' "$password" > /etc/hysteria/password)
  echo "generated a new password"
fi
cat > /etc/hysteria/config.yaml <<EOF
# Hysteria 2 server. QUIC on UDP 443 only; Apache keeps TCP 443.
listen: :443

tls:
  cert: $CRED_DIR/fullchain.pem
  key: $CRED_DIR/privkey.pem

auth:
  type: password
  password: $password

# Anyone speaking HTTP/3 without the password is shown the Apache site.
masquerade:
  type: proxy
  proxy:
    url: https://$DOMAIN/
    rewriteHost: true
EOF
chown root:hysteria /etc/hysteria/config.yaml; chmod 640 /etc/hysteria/config.yaml
(umask 077; printf 'hysteria2://%s@%s:443/?sni=%s#%s\n' "$password" "$DOMAIN" "$DOMAIN" "$DOMAIN" > /etc/hysteria/client-uri.txt)

echo "== systemd unit"
cat > /etc/systemd/system/hysteria-server.service <<EOF
[Unit]
Description=Hysteria 2 server (QUIC proxy on UDP 443)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=hysteria
Group=hysteria
ExecStart=/usr/local/bin/hysteria server --config /etc/hysteria/config.yaml
# Unprivileged user; the only extra right is binding a port below 1024.
# (No mount-namespace sandboxing: this host fails to set one up.)
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
# Keep the proxy from starving Apache on this 1 GB machine.
MemoryMax=300M
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

echo "== certificate renewal hook"
install -d /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/restart-hysteria.sh <<EOF
#!/bin/sh
# The hysteria user cannot read /etc/letsencrypt, so give it its own copy of
# the certificate and key, then restart the service to load them.
install -m 640 -o root -g hysteria $CERT_DIR/fullchain.pem /etc/hysteria/fullchain.pem
install -m 640 -o root -g hysteria $CERT_DIR/privkey.pem /etc/hysteria/privkey.pem
systemctl try-restart hysteria-server.service
EOF
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/restart-hysteria.sh
/etc/letsencrypt/renewal-hooks/deploy/restart-hysteria.sh

echo "== UDP buffer limits"
cat > /etc/sysctl.d/90-hysteria.conf <<'EOF'
# Larger UDP socket buffer ceilings for QUIC (Hysteria 2).
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
EOF
sysctl -q -p /etc/sysctl.d/90-hysteria.conf

echo "== firewall"
ufw allow 443/udp comment 'hysteria2' | tail -2

echo "== start"
systemctl daemon-reload
systemctl enable -q hysteria-server.service
systemctl restart hysteria-server.service
sleep 3
systemctl is-active hysteria-server.service
journalctl -u hysteria-server.service -n 8 --no-pager -o cat | sed "s/$password/<password>/g"

echo "== checks"
echo "-- udp 443:"; ss -H -ulnp 'sport = :443' | awk '{print $1, $4, $NF}'
echo "-- tcp 443 still apache: $(ss -H -tlnp 'sport = :443' | grep -c apache2) listener line(s)"
apache_after="$(systemctl show apache2 -p ActiveEnterTimestamp --value)"
[ "$apache_before" = "$apache_after" ] && echo "-- apache not restarted (running since $apache_after)" || echo "-- WARNING: apache start time changed: $apache_before -> $apache_after"
curl -s -o /dev/null -w "-- https://$DOMAIN -> HTTP %{http_code}\n" --max-time 10 "https://$DOMAIN/"
echo "-- memory: $(systemctl show hysteria-server -p MemoryCurrent --value | awk '{printf "%.1f MB", $1/1048576}') used by hysteria; $(free -m | awk 'NR==2{print $7}') MB available"
