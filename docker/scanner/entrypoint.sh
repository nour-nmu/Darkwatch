#!/bin/sh
# Firewall first, then give up root, then start the scanner service.
#
# A scanned page can name any address, for example as a script to download, and a DNS
# name can start to point at a private address after it was checked. Only a rule at
# connection time stops both: the scanner cannot connect to private networks, to this
# computer or to cloud metadata services. The lab websites are the one exception.
# If a rule cannot be set, the script stops and nothing can be scanned.
set -eu

ipt=iptables
$ipt -S OUTPUT >/dev/null 2>&1 || ipt=iptables-legacy

$ipt -F OUTPUT
$ipt -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT  # answers to the worker
$ipt -A OUTPUT -d 127.0.0.11 -j ACCEPT                               # Docker's DNS
$ipt -A OUTPUT -d "${LAB_SUBNET:?}" -p tcp --dport 80 -j ACCEPT
for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
           192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
  $ipt -A OUTPUT -d "$net" -j REJECT
done
# No IPv6 at all, so nothing can go around the rules above.
if [ -e /proc/net/if_inet6 ]; then
  ip6=ip6tables
  $ip6 -S OUTPUT >/dev/null 2>&1 || ip6=ip6tables-legacy
  $ip6 -P OUTPUT DROP
fi

echo "firewall ready"
exec setpriv --reuid scanner --regid scanner --clear-groups --bounding-set=-all --no-new-privs \
  /venv/bin/uvicorn darkwatch.scanner.service:app --host 0.0.0.0 --port 9000 --log-level warning
