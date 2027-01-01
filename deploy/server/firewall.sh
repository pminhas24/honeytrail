#!/bin/bash
# Host firewall for the honeypot server. Installed by `setup`, run at every boot
# before Docker starts. Safe to run again at any time.
#
# In:   admin SSH port, from the admin address only. Ports 22 and 23 belong to
#       Cowrie and reach it through Docker's own forwarding rules.
# Out:  DNS, NTP, HTTP and HTTPS for updates. Everything else is refused.
# Trap: the Cowrie container may answer visitors but never open a connection,
#       neither to the internet nor to this host.
set -euo pipefail
# shellcheck source=/dev/null
source /etc/honeytrail.conf # ADMIN_IP, ADMIN_PORT, LOCKED

# Fill a chain in one atomic step, so there is never a moment without rules.
apply() { # apply iptables|ip6tables CHAIN < rules
  { echo '*filter'; echo ":$2 - [0:0]"; sed "s/^/-A $2 /"; echo COMMIT; } | "$1-restore" --noflush -w 10
}

for tool in iptables ip6tables; do
  version=4; icmp=icmp; dhcp=67
  if [ "$tool" = ip6tables ]; then version=6; icmp=ipv6-icmp; dhcp=547; fi

  {
    echo "-i lo -j ACCEPT"
    echo "-i br-trap -j DROP"
    echo "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
    echo "-m conntrack --ctstate INVALID -j DROP"
    echo "-p $icmp -j ACCEPT"
    if [ "$version" = 4 ]; then
      echo "-p tcp -s $ADMIN_IP --dport $ADMIN_PORT -j ACCEPT"
      # Until the new login is confirmed, the original SSH port stays open.
      if [ "$LOCKED" != yes ]; then echo "-p tcp --dport 22 -j ACCEPT"; fi
    else
      echo "-p udp --dport 546 -j ACCEPT"
    fi
    echo "-j DROP"
  } | apply "$tool" HONEYTRAIL-IN

  {
    echo "-o lo -j ACCEPT"
    echo "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
    echo "-p $icmp -j ACCEPT"
    echo "-p udp -m multiport --dports 53,123,$dhcp -j ACCEPT"
    echo "-p tcp -m multiport --dports 53,80,443 -j ACCEPT"
    echo "-j REJECT"
  } | apply "$tool" HONEYTRAIL-OUT

  for pair in INPUT:HONEYTRAIL-IN OUTPUT:HONEYTRAIL-OUT; do
    "$tool" -w 10 -C "${pair%%:*}" -j "${pair##*:}" 2>/dev/null ||
      "$tool" -w 10 -I "${pair%%:*}" 1 -j "${pair##*:}"
  done
done

# Docker never changes DOCKER-USER if it already exists, and always checks it first.
{
  echo "-i br-trap -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
  echo "-i br-trap -j DROP"
  # A visitor cannot tie up more than a modest share of connections.
  echo "-o br-trap -p tcp --syn -m connlimit --connlimit-above 20 --connlimit-mask 32 -j DROP"
  echo "-j RETURN"
} | apply iptables DOCKER-USER
