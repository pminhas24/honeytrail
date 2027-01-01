#!/bin/bash
# Rehearses docs/DEPLOY.md against a throwaway Ubuntu server in Docker:
#   bash tests/server/rehearse.sh
#
# Three containers share an isolated network: the server, the admin's PC and an
# attacker. Nothing is published to this machine or the internet. The server
# container is privileged because it runs systemd, a firewall and Docker; it
# only runs code from this repository. 11.22.33.0/24 is used because `setup`
# insists on a public address; it never leaves the Docker network.
#
# Not part of CI: it needs a privileged container and takes a few minutes.
# ok NAME COMMAND expects success, no NAME COMMAND expects failure.
# shellcheck disable=SC2016
set -u
export MSYS_NO_PATHCONV=1
ROOT=$(cd "$(dirname "$0")/../.." && { pwd -W 2>/dev/null || pwd; })
COWRIE=$(grep -oE 'cowrie/cowrie:[0-9.]+' "$ROOT/deploy/server/docker-compose.yml")
OUT=$(mktemp)
FAILED=0
X="docker exec ht-srv" PC="docker exec ht-pc" BAD="docker exec ht-bad"

cleanup() {
  docker rm -f ht-srv ht-pc ht-bad
  docker volume rm ht-docker ht-containerd ht-data
  docker network rm ht-net
} >/dev/null 2>&1
trap 'cleanup; rm -f "$OUT"' EXIT
cleanup

set -e
docker build -q -t honeytrail-rehearsal "$ROOT/tests/server" >/dev/null
docker network create --subnet 11.22.33.0/24 ht-net >/dev/null
docker run -d --name ht-srv --hostname srv --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp \
  -v ht-docker:/var/lib/docker -v ht-containerd:/var/lib/containerd -v ht-data:/srv \
  -v "$ROOT/deploy/server:/root/src:ro" --network ht-net --ip 11.22.33.10 honeytrail-rehearsal >/dev/null
for n in pc:20 bad:30; do
  docker run -d --init --name "ht-${n%%:*}" --network ht-net --ip "11.22.33.${n##*:}" \
    -v "$ROOT:/repo:ro" --entrypoint sleep honeytrail-rehearsal infinity >/dev/null
done
$PC sh -c 'ssh-keygen -q -t ed25519 -N "" -C admin -f /root/admin; ssh-keygen -q -t ed25519 -N "" -C pull -f /root/pull'
# The attacker even has the admin key: the firewall must stop them anyway.
$PC cat /root/admin | docker exec -i ht-bad sh -c 'umask 077; cat >/root/admin'
$PC cat /root/admin.pub | docker exec -i ht-srv sh -c \
  'cp -r /root/src /root/server; chmod +x /root/server/*; mkdir -p /root/.ssh; cat >/root/.ssh/authorized_keys'
$X systemctl is-system-running --wait >/dev/null
if docker image inspect "$COWRIE" >/dev/null 2>&1; then
  docker save "$COWRIE" | docker exec -i ht-srv docker load >/dev/null # saves a download
fi
set +e

ok() { if eval "$2" >"$OUT" 2>&1; then echo "PASS $1"; else bad "$1"; fi; }
no() { if eval "$2" >"$OUT" 2>&1; then bad "$1"; else echo "PASS $1"; fi; }
bad() { echo "FAIL $1"; tail -5 "$OUT"; FAILED=1; }
A=$($PC cat /root/admin.pub); L=$($PC cat /root/pull.pub)
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=4 -o LogLevel=ERROR"
no "prepare rejects a private admin IP" "$X /root/server/setup prepare 192.168.1.5 '$A' '$L'"
no "prepare rejects identical keys" "$X /root/server/setup prepare 11.22.33.20 '$A' '$A'"
no "prepare rejects a key with options" "$X /root/server/setup prepare 11.22.33.20 'command=\"x\" $A' '$L'"
ok "prepare runs" "$X /root/server/setup prepare 11.22.33.20 '$A' '$L'"
P=$($X sh -c '. /etc/honeytrail.conf; echo $ADMIN_PORT'); echo "admin port $P"
ok "old port 22 still accepts the original login" "$PC ssh $SSHO -i /root/admin root@11.22.33.10 true"
ok "new login works on the new port" "$PC ssh $SSHO -i /root/admin -p $P trailadmin@11.22.33.10 sudo true"
no "lock refuses outside the new login" "$X env SSH_CONNECTION='11.22.33.20 1 11.22.33.10 22' SUDO_USER=root /root/server/setup lock"
$X cp -r /root/server /home/trailadmin/server; $X chown -R trailadmin /home/trailadmin/server
ok "lock through the new login" "$PC ssh $SSHO -i /root/admin -p $P trailadmin@11.22.33.10 'sudo SSH_CONNECTION=\"\$SSH_CONNECTION\" ./server/setup lock'"
sleep 6
ok "admin login still works after lock" "$PC ssh $SSHO -i /root/admin -p $P trailadmin@11.22.33.10 true"
no "root login is refused" "$PC ssh $SSHO -i /root/admin -p $P root@11.22.33.10 true"
no "another address cannot reach the admin port" "$BAD ssh $SSHO -i /root/admin -p $P trailadmin@11.22.33.10 true"
ok "attacker on port 22 reaches Cowrie" "$BAD timeout 9 bash -c 'exec 3<>/dev/tcp/11.22.33.10/22; timeout 5 head -c 7 <&3 | grep SSH-2.0'"
ok "attacker on port 23 reaches Cowrie" "$BAD timeout 9 bash -c 'exec 3<>/dev/tcp/11.22.33.10/23; timeout 5 head -c 3 <&3 | wc -c | grep 3'"
ok "port 22 is Cowrie, not sshd" "$X ss -Hltnp 'sport = :22' | grep docker-proxy"
ok "log pull list" "$PC ssh $SSHO -i /root/pull -p $P logpull@11.22.33.10 list | grep 202"
no "log pull key cannot run a shell" "$PC ssh $SSHO -i /root/pull -p $P logpull@11.22.33.10 id"
no "log pull user cannot see captured files" "$X runuser -u logpull -- ls /srv/honeytrail/var/lib/downloads"
C=$($X docker ps -q | head -1)
PROBE='import socket,sys; socket.create_connection((sys.argv[1],int(sys.argv[2])),4)'
no "Cowrie cannot reach the internet" "$X docker exec $C python3 -c '$PROBE' 1.1.1.1 443"
no "Cowrie cannot reach the host SSH port" "$X docker exec $C python3 -c '$PROBE' 11.22.33.10 $P"
ok "host can still fetch updates over HTTPS" "$X curl -sS -m 8 -o /dev/null https://archive.ubuntu.com"
no "host cannot open other outbound ports" "$X timeout 5 bash -c '</dev/tcp/11.22.33.30/2200'"
ok "data volume is noexec" "$X sh -c 'mount | grep /srv/honeytrail/var | grep noexec'"
no "a stored file cannot run" "$X sh -c 'cp /bin/true /srv/honeytrail/var/lib/t; chmod +x /srv/honeytrail/var/lib/t; /srv/honeytrail/var/lib/t'"
ok "maintenance runs" "$X /opt/honeytrail/maintenance"
ok "prepare again is safe (idempotent)" "$X /root/server/setup prepare 11.22.33.20 '$A' '$L'"
ok "still one fstab line and same port" "$X sh -c 'test \$(grep -c data.img /etc/fstab) = 1 && grep -q ADMIN_PORT=$P /etc/honeytrail.conf && grep -q LOCKED=yes /etc/honeytrail.conf'"
ok "one jump per chain" "$X sh -c 'test \$(iptables -S INPUT | grep -c HONEYTRAIL) = 1 && test \$(iptables -S DOCKER-USER | wc -l) = 5'"


no "log pull key cannot forward ports" "$PC timeout 6 ssh $SSHO -i /root/pull -p $P -W 127.0.0.1:$P logpull@11.22.33.10 </dev/null | grep SSH-"
ok "Cowrie logs the attacker's real address" "$X grep -q '\"src_ip\":\"11.22.33.30\"' /srv/honeytrail/var/log/cowrie.json"
$PC sh -c "mkdir -p /root/.ssh; ssh-keyscan -p $P 11.22.33.10 >/root/.ssh/known_hosts 2>/dev/null"
ok "the Python pull client works over SSH" "$PC env PYTHONPATH=/repo python3 -c '
from pathlib import Path
from honeytrail import pull
r = pull.ssh_remote(\"11.22.33.10\", \"$P\", \"/root/pull\")
first = pull.pull(r, Path(\"/root/logs\"), Path(\"/root/logs/feed.json\"))
assert sum(first.values()) > 500, first
'"
ok "log pull reads the log" "$PC ssh $SSHO -i /root/pull -p $P logpull@11.22.33.10 read \$(date -u +%F) 0 | grep -q cowrie.session.connect"
ok "admin-ip change" "$X /root/server/setup admin-ip 11.22.33.21"
no "old admin address is now blocked" "$PC ssh $SSHO -i /root/admin -p $P trailadmin@11.22.33.10 true"
ok "honeypot kept running through the change" "$BAD timeout 9 bash -c 'exec 3<>/dev/tcp/11.22.33.10/22; head -c 7 <&3 | grep SSH-2.0'"
ok "change it back" "$X /root/server/setup admin-ip 11.22.33.20"
docker restart ht-srv >/dev/null; $X systemctl is-system-running --wait >/dev/null; sleep 5
ok "after reboot: honeypot is back" "$BAD timeout 9 bash -c 'exec 3<>/dev/tcp/11.22.33.10/22; head -c 7 <&3 | grep SSH-2.0'"
ok "after reboot: admin login works" "$PC ssh $SSHO -i /root/admin -p $P trailadmin@11.22.33.10 true"
no "after reboot: admin port closed to others" "$BAD ssh $SSHO -i /root/admin -p $P trailadmin@11.22.33.10 true"
C=$($X docker ps -q | head -1)
no "after reboot: Cowrie still has no way out" "$X docker exec $C python3 -c '$PROBE' 1.1.1.1 443"
ok "after reboot: volume mounted noexec" "$X sh -c 'mount | grep /srv/honeytrail/var | grep noexec'"

[ "$FAILED" = 0 ] && echo "All server checks passed."
exit "$FAILED"
