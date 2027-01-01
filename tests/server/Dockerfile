# A stand-in for a fresh Ubuntu 24.04 cloud server. Used only by rehearse.sh.
FROM ubuntu:24.04
ENV container=docker DEBIAN_FRONTEND=noninteractive
RUN apt-get update -q && apt-get install -y -q systemd systemd-sysv udev docker.io docker-compose-v2 iptables python3 openssh-server openssh-client unattended-upgrades sudo iproute2 curl adduser e2fsprogs kmod >/dev/null && apt-get -y -q upgrade >/dev/null
RUN systemctl enable ssh.socket; systemctl mask systemd-udevd.service getty.target console-getty.service systemd-resolved 2>/dev/null; true
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
