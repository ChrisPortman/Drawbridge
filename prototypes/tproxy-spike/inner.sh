#!/bin/sh
# PROTOTYPE, throwaway. Runs inside a NET_ADMIN container. Topology: c --ext-- gw --int-- b
set -e
mount -o remount,rw /proc/sys
apt-get -qq update >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y procps python3 nftables iproute2 conntrack >/dev/null
for n in c gw b; do ip netns add $n; ip -n $n link set lo up; done
ip link add ext netns gw type veth peer name eth0 netns c
ip link add int netns gw type veth peer name eth0 netns b
ip -n c addr add 10.9.0.2/24 dev eth0; ip -n c addr add fd09::2/64 dev eth0 nodad
ip -n gw addr add 10.9.0.1/24 dev ext; ip -n gw addr add fd09::1/64 dev ext nodad
ip -n gw addr add 10.8.0.1/24 dev int; ip -n gw addr add fd08::1/64 dev int nodad
ip -n b addr add 10.8.0.2/24 dev eth0; ip -n b addr add fd08::2/64 dev eth0 nodad
for n in c gw b; do ip -n $n link set dev $(ip -n $n -o link | awk -F': ' '!/lo/{print $2}' | cut -d@ -f1 | head -1) up; done
ip -n gw link set int up
ip -n c route add default via 10.9.0.1; ip -n c -6 route add default via fd09::1
ip -n b route add default via 10.8.0.1; ip -n b -6 route add default via fd08::1
ip netns exec gw sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0   # nothing is forwarded
ip netns exec gw sysctl -qw net.ipv4.conf.all.rp_filter=${RPF:-0} net.ipv4.conf.ext.rp_filter=${RPF:-0} net.ipv4.conf.int.rp_filter=${RPF:-0}
ip netns exec gw nft -f /spike/gw.nft
ip -n gw rule add fwmark 1 lookup 100;    ip -n gw route add local 0.0.0.0/0 dev lo table 100
ip -n gw -6 rule add fwmark 1 lookup 100; ip -n gw -6 route add local ::/0 dev lo table 100
ip netns exec b python3 /spike/backend.py & ip netns exec gw python3 /spike/proxy.py & sleep 1
echo "--- rp_filter=${RPF:-0}"
echo "IPv4:"; ip netns exec c python3 -c 'import socket;s=socket.create_connection(("10.8.0.2",80),3);print(s.recv(99).decode().strip())' || echo FAIL
echo "IPv6:"; ip netns exec c python3 -c 'import socket;s=socket.create_connection(("fd08::2",80),3);print(s.recv(99).decode().strip())' || echo FAIL
echo "gw conntrack:"; ip netns exec gw conntrack -L 2>/dev/null | grep dport=80 || true
