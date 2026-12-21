#!/bin/bash
pw="$(cat /etc/hysteria/password)"
systemctl --version | head -1
systemctl is-active hysteria-server.service
systemctl status hysteria-server.service --no-pager -n 0 2>&1 | sed -n 1,8p
echo "== log"
journalctl -u hysteria-server.service -n 25 --no-pager -o cat | sed "s/$pw/<password>/g"
echo "== apache"
systemctl is-active apache2; ss -H -tlnp 'sport = :443' | grep -c apache2
