#!/bin/bash
# Installs /usr/local/sbin/hysteria-passwd on the server: an interactive
# command that asks for a new Hysteria password and applies it.
set -euo pipefail
cat > /usr/local/sbin/hysteria-passwd <<'EOF'
#!/bin/bash
# Change the Hysteria 2 password. Run as root in an interactive terminal.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run this as root."; exit 1; }
conf=/etc/hysteria/config.yaml
# The server name is whatever the current client link uses.
domain="$(sed -E 's#^hysteria2://[^@]*@([^:/]+).*#\1#' /etc/hysteria/client-uri.txt)"

read -r -s -p "New password (letters, digits, . _ ~ -  |  leave empty to generate one): " p1; echo
if [ -z "$p1" ]; then
  p1="$(openssl rand -hex 16)"
  echo "Generated a random password."
else
  if ! [[ "$p1" =~ ^[A-Za-z0-9._~-]{8,}$ ]]; then
    echo "Not changed: use at least 8 characters from letters, digits, . _ ~ -"; exit 1
  fi
  read -r -s -p "Repeat it: " p2; echo
  [ "$p1" = "$p2" ] || { echo "Not changed: the two entries differ."; exit 1; }
fi

cp -p "$conf" "$conf.bak"
sed -i -E "s|^(  password: ).*|\1\"$p1\"|" "$conf"
systemctl restart hysteria-server.service
sleep 2
if ! systemctl is-active -q hysteria-server.service; then
  cp -p "$conf.bak" "$conf"
  systemctl restart hysteria-server.service
  echo "Not changed: the server did not start with the new config, so the old one was restored."; exit 1
fi
(umask 077
 printf '%s' "$p1" > /etc/hysteria/password
 printf 'hysteria2://%s@%s:443/?sni=%s#%s\n' "$p1" "$domain" "$domain" "$domain" > /etc/hysteria/client-uri.txt)
rm -f "$conf.bak"
echo "Password changed. Clients using the old one are now refused."
echo "New client link:"
cat /etc/hysteria/client-uri.txt
EOF
chmod 750 /usr/local/sbin/hysteria-passwd
bash -n /usr/local/sbin/hysteria-passwd && echo "installed, syntax ok"
echo "-- rejection path (too-short input, nothing should change):"
before="$(sha256sum /etc/hysteria/config.yaml)"
printf 'short\n' | /usr/local/sbin/hysteria-passwd || true
[ "$before" = "$(sha256sum /etc/hysteria/config.yaml)" ] && echo "config unchanged" || echo "WARNING: config changed"
systemctl is-active hysteria-server.service
