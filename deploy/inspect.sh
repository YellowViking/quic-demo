#!/bin/bash
# Read-only inspection of the server. Changes nothing.
echo "== system"; . /etc/os-release; echo "$PRETTY_NAME"; uname -mr
echo "== listeners on 443 (tcp)"; ss -H -tlnp 'sport = :443'
echo "== listeners on 443 (udp)"; ss -H -ulnp 'sport = :443'
echo "== listeners on 80 (tcp)"; ss -H -tlnp 'sport = :80'
echo "== apache"; systemctl is-active apache2 2>&1; apache2 -v 2>/dev/null | head -1
echo "== apache vhosts"; apache2ctl -S 2>/dev/null | grep -E 'port 443|namevhost|alias' | head -30
echo "== apache alt-svc / http3 mentions"; grep -rIl -i 'alt-svc' /etc/apache2 2>/dev/null | head
echo "== certificates"; ls -1 /etc/letsencrypt/live 2>/dev/null
for d in /etc/letsencrypt/live/*/; do
  [ -f "$d/fullchain.pem" ] && { echo "-- $d"; openssl x509 -in "$d/fullchain.pem" -noout -subject -enddate -ext subjectAltName 2>/dev/null | sed 's/^/   /'; }
done
echo "== certbot timers/hooks"; systemctl list-timers --no-pager 2>/dev/null | grep -i -E 'certbot|acme' ; ls -1 /etc/letsencrypt/renewal-hooks/deploy 2>/dev/null
echo "== firewall"
command -v ufw >/dev/null && ufw status 2>&1 | head -30
command -v nft >/dev/null && { echo "-- nft ruleset lines: $(nft list ruleset 2>/dev/null | wc -l)"; nft list ruleset 2>/dev/null | grep -n -i -E 'hook input|policy|dport|udp' | head -40; }
command -v iptables >/dev/null && { echo "-- iptables INPUT"; iptables -S INPUT 2>/dev/null | head -30; }
echo "== existing hysteria"; command -v hysteria; systemctl list-unit-files --no-pager 2>/dev/null | grep -i hysteria; ls -la /etc/hysteria 2>/dev/null
echo "== other proxies"; systemctl list-units --type=service --state=running --no-pager 2>/dev/null | grep -i -E 'shadowsocks|ss-server|xray|v2ray|sing-box|trojan|tuic|caddy|nginx|envoy'
echo "== resources"; nproc; free -m | sed -n 2p; df -h / | tail -1
echo "== public addresses"; ip -o -4 addr show scope global | awk '{print $2, $4}'; ip -o -6 addr show scope global | awk '{print $2, $4}'
echo "== tools"; for t in curl wget openssl sha256sum systemctl; do command -v $t >/dev/null && echo "$t ok" || echo "$t MISSING"; done
echo "== site check from the server itself"; curl -s -o /dev/null -w "https://$DOMAIN -> HTTP %{http_code}, protocol %{http_version}\n" --max-time 10 "https://$DOMAIN/"
