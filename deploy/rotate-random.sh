#!/bin/bash
# Runs hysteria-passwd with an empty answer, so it generates a random password.
# The new link is filtered out of the output so it never leaves the server.
old="$(sha256sum < /etc/hysteria/password)"
printf '\n' | /usr/local/sbin/hysteria-passwd | grep -v '^hysteria2://'
[ "$old" != "$(sha256sum < /etc/hysteria/password)" ] && echo "password file changed" || echo "password file NOT changed"
systemctl is-active hysteria-server.service
ls -l /etc/hysteria/client-uri.txt /etc/hysteria/password | awk '{print $1, $3, $4, $NF}'
