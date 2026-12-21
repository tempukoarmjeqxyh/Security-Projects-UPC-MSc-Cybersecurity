#!/bin/sh
# Containers on mgmt may only connect out on 53/80/443, the rest is logged and dropped.
# Uses DOCKER-USER because UFW doesn't filter Docker-published ports.
set -eu
NET=172.31.0.0/24

iptables -N DOCKER-USER 2>/dev/null || true
iptables -F DOCKER-USER
iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A DOCKER-USER -s "$NET" -d "$NET" -j RETURN
iptables -A DOCKER-USER -s "$NET" -p udp --dport 53 -j RETURN
iptables -A DOCKER-USER -s "$NET" -p tcp -m multiport --dports 53,80,443 -j RETURN
iptables -A DOCKER-USER -s "$NET" -m conntrack --ctstate NEW -m limit --limit 10/min \
  -j LOG --log-prefix "EGRESS-DROP "
iptables -A DOCKER-USER -s "$NET" -m conntrack --ctstate NEW -j DROP
iptables -A DOCKER-USER -j RETURN

iptables -S DOCKER-USER
