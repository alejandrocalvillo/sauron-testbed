#!/bin/bash
# =============================================================================
# net/rollback_uplink_path.sh — deshace net/uplink_path.sh.
# =============================================================================
source "$(dirname "$0")/../lib/common.sh"

ue_exec "iptables -t nat -D POSTROUTING -s $UPLINK_NET -o $UE_TUN_IF -j SNAT --to-source $UE_IP 2>/dev/null; \
         ip rule del pref 90 from $UPLINK_NET iif eth0 lookup $UE_ROUTE_TABLE 2>/dev/null; true"
sudo iptables -D DOCKER-USER -s "$UPLINK_NET" -j ACCEPT 2>/dev/null
sudo iptables -D DOCKER-USER -d "$UPLINK_NET" -j ACCEPT 2>/dev/null
sudo ip rule del pref 90 from "$UPLINK_NET" iif "$HOST_IF" lookup "$UPLINK_TABLE" 2>/dev/null
sudo ip route flush table "$UPLINK_TABLE" 2>/dev/null
sudo ip addr del "$UPLINK_GW_CIDR" dev "$HOST_IF" 2>/dev/null
echo "[uplink] ruta de subida revertida"
